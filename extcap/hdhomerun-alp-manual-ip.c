/* hdhomerun-alp.c
 * hdhomerun-alp is an extcap tool used to get packets exported from a hdhomerun via http in ALP payload format
 *
 * Copyright 2022, jjustman <jjustman@ngbp.org>
 *
 * borrowed from udpdump.c
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN "hdhomerun_alp_manual_ip"

#include <extcap/extcap-base.h>

#include <glib.h>
#include <glib/gprintf.h>
#include <stdlib.h>

#ifdef HAVE_SYS_TIME_H
	#include <sys/time.h>
#endif

#ifdef HAVE_NETINET_IN_H
	#include <netinet/in.h>
#endif

#include <string.h>
#include <errno.h>

#ifdef HAVE_UNISTD_H
	#include <unistd.h>
#endif

#ifdef HAVE_LIBCURL
	#include <curl/curl.h>
#endif

#include <libhdhomerun/hdhomerun.h>
#include <libhdhomerun/fixups_strnstr.h>
#include <libhdhomerun/jsmn.h>

#include <writecap/pcapio.h>
#include <wiretap/wtap.h>
#include <wsutil/strtoi.h>
#include <wsutil/inet_addr.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/socket.h>
#include <wsutil/please_report_bug.h>

#include <wsutil/wslog.h>
#include <app/application_flavor.h>

#define PCAP_SNAPLEN 0xffff

#define HDHOMERUN_MANUAL_EXTCAP_INTERFACE		"hdhomerun-alp-manual-ip"
#define HDHOMERUN_DEFAULT_CHANNEL 				"ch34p0p1"

#define HDHOMERUN_ALP_EXTCAP_INTERFACE 			"hdhomerun_alp"
#define HDHOMERUN_ALP_EXTCAP_VERSION_MAJOR 		"0"
#define HDHOMERUN_ALP_EXTCAP_VERSION_MINOR		"1"
#define HDHOMERUN_ALP_EXTCAP_VERSION_RELEASE	"0"

#define PKT_BUF_SIZE 65535

#define HDHOMERUN_ALP_EXTCAP_EXPORT_HEADER_LEN 40

/* Tags (from exported_pdu.h) */
#define EXP_PDU_TAG_PROTO_NAME	12
#define EXP_PDU_TAG_IPV4_SRC	20
#define EXP_PDU_TAG_IPV4_DST	21
#define EXP_PDU_TAG_SRC_PORT	25
#define EXP_PDU_TAG_DST_PORT	26

static gboolean run_loop = TRUE;

enum {
	EXTCAP_BASE_OPTIONS_ENUM,
	OPT_HELP,
	OPT_VERSION,
	OPT_HDHOMERUN_IP_ADDRESS,
	OPT_HDHOMERUN_CHANNEL
};

static const struct ws_option longopts[] = {
	EXTCAP_BASE_OPTIONS,
	/* Generic application options */
	{ "help", ws_no_argument, NULL, OPT_HELP},
	{ "version", ws_no_argument, NULL, OPT_VERSION},
	/* Interfaces options */
	{ "hdhomerun_ip_address", ws_required_argument, NULL, OPT_HDHOMERUN_IP_ADDRESS},
	{ "hdhomerun_channel", ws_required_argument, NULL, OPT_HDHOMERUN_CHANNEL},

	{ 0, 0, 0, 0 }
};



typedef struct curl_callback_context_pcap {

	//for alp-pcap pipe i/o flush
	FILE* 		pcap_fp;
	guint 		invocation_count;

	//for in-memory (e.g. .json) object capture
	gboolean 	use_in_memory_payload;
	char* 		response;
	size_t		size;

	size_t 		total_bytes_received;

} curl_callback_context_pcap_t;

static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp)
{
  size_t realsize = size * nmemb;
  curl_callback_context_pcap_t* curl_callback_context_pcap = (curl_callback_context_pcap_t *)userp;

  curl_callback_context_pcap->total_bytes_received += realsize;

  if(!curl_callback_context_pcap->use_in_memory_payload) {

	  g_debug("::WriteMemoryCallback, realsize: %lu, pcap_fp: %p, run_loop: %d, callback invocation count: %d, total_bytes_received: %lu",
			  realsize, curl_callback_context_pcap->pcap_fp, run_loop, curl_callback_context_pcap->invocation_count++, curl_callback_context_pcap->total_bytes_received);
	  if(run_loop) {
		  if(curl_callback_context_pcap->pcap_fp) {
			  if(size) {
				  fwrite(contents, realsize, 1, curl_callback_context_pcap->pcap_fp);
				  fflush(curl_callback_context_pcap->pcap_fp);
			  }
			  return realsize;
		  } else {
			  g_error("mem->pcap_fd is NULL!");
		  }
	  } else {
		  g_info("exiting callback loop");
	  }
  } else {
	   char *ptr = realloc(curl_callback_context_pcap->response, curl_callback_context_pcap->size + realsize + 1);
	   if(ptr == NULL)
	     return 0;  /* out of memory! */

	   curl_callback_context_pcap->response = ptr;
	   memcpy(&(curl_callback_context_pcap->response[curl_callback_context_pcap->size]), contents, realsize);
	   curl_callback_context_pcap->size += realsize;
	   curl_callback_context_pcap->response[curl_callback_context_pcap->size] = 0;

	   return realsize;
  }

  return -1;

}
//hdhomerun sig handlers



//use GArray*
typedef struct atsc3_frequency_plps {
	int frequency_hz;
	char* plp_info_string;

	guint listen_plp[4]; //note 0xff means ignore
} atsc3_frequency_plps_t;


static int list_config(char *interface) {
	unsigned inc = 0;

	if (!interface) {
		g_warning("No interface specified.");
		return EXIT_FAILURE;
	}


	printf("arg {number=%u}{call=--hdhomerun_ip_address}{display=HDHomeRun IP address to connect to}"
			"{type=string}{required=true}{tooltip=IPv4 address of the HDHomeRun tuner}\n",
			inc++);

	printf("arg {number=%u}{call=--hdhomerun_channel}{display=ATSC3 Channel to listen}"
			"{type=string}{default=ch34p0}{tooltip=Channel and PLPs to listen}\n",
			inc++);

//	printf("value {arg=%u}{value=ch%d%s}{display=ATSC3 RF Channel: %d (plps: %s)}\n",
//			inc - 1, atsc3_frequency_plps->frequency_hz, my_plp_string,  atsc3_frequency_plps->frequency_hz, my_plp_string);

	extcap_config_debug(&inc);

	return EXIT_SUCCESS;
}

/*
 * lineup.json?tuning response payload looks like:
 *
 * [{"GuideNumber":"<major.minor>","GuideName":"<call sign>","Modulation":"atsc3",
 *   "Frequency":<hz>,"PLPConfig":"<plps>","ProgramNumber":<n>,"VideoCodec":"HEVC",
 *   "ATSC3":1,"URL":"http://<device-ip>:5004/auto/v<major.minor>"}, ...]
 */
static void exit_from_loop(int signo _U_)
{
	g_warning("Exiting from main loop");
	run_loop = FALSE;
}

static int setup_dumpfile(const char* fifo, FILE** fp)
{

	if (!g_strcmp0(fifo, "-")) {
		*fp = stdout;
		return EXIT_SUCCESS;
	}

	*fp = fopen(fifo, "wb");
	if (!(*fp)) {
		g_warning("Error creating output file: %s", g_strerror(errno));
		return EXIT_FAILURE;
	}
//	libpcap_write_file_header()
//	if (!libpcap_write_file_header(*fp, 252, PCAP_SNAPLEN, FALSE, &bytes_written, &err)) {
//		g_warning("Can't write pcap file header: %s", g_strerror(err));
//		return EXIT_FAILURE;
//	}

	return EXIT_SUCCESS;
}
//
//static void add_proto_name(guint8* mbuf, guint* offset, const char* proto_name)
//{
//	size_t proto_str_len = strlen(proto_name);
//	guint16 proto_name_len = (guint16)((proto_str_len + 3) & 0xfffffffc);
//
//	mbuf[*offset] = 0;
//	mbuf[*offset+1] = EXP_PDU_TAG_PROTO_NAME;
//	*offset += 2;
//	mbuf[*offset] = proto_name_len >> 8;
//	mbuf[*offset+1] = proto_name_len & 0xff;
//	*offset += 2;
//
//	memcpy(mbuf + *offset, proto_name, proto_str_len);
//	*offset += proto_name_len;
//}
//
//static void add_ip_source_address(guint8* mbuf, guint* offset, uint32_t source_address)
//{
//	mbuf[*offset] = 0x00;
//	mbuf[*offset+1] = EXP_PDU_TAG_IPV4_SRC;
//	mbuf[*offset+2] = 0;
//	mbuf[*offset+3] = 4;
//	*offset += 4;
//	memcpy(mbuf + *offset, &source_address, 4);
//	*offset += 4;
//}
//
//static void add_ip_dest_address(guint8* mbuf, guint* offset, uint32_t dest_address)
//{
//	mbuf[*offset] = 0;
//	mbuf[*offset+1] = EXP_PDU_TAG_IPV4_DST;
//	mbuf[*offset+2] = 0;
//	mbuf[*offset+3] = 4;
//	*offset += 4;
//	memcpy(mbuf + *offset, &dest_address, 4);
//	*offset += 4;
//}
//
//static void add_udp_source_port(guint8* mbuf, guint* offset, uint16_t src_port)
//{
//	uint32_t port = htonl(src_port);
//
//	mbuf[*offset] = 0;
//	mbuf[*offset+1] = EXP_PDU_TAG_SRC_PORT;
//	mbuf[*offset+2] = 0;
//	mbuf[*offset+3] = 4;
//	*offset += 4;
//	memcpy(mbuf + *offset, &port, 4);
//	*offset += 4;
//}
//
//static void add_udp_dst_port(guint8* mbuf, guint* offset, uint16_t dst_port)
//{
//	uint32_t port = htonl(dst_port);
//
//	mbuf[*offset] = 0;
//	mbuf[*offset+1] = EXP_PDU_TAG_DST_PORT;
//	mbuf[*offset+2] = 0;
//	mbuf[*offset+3] = 4;
//	*offset += 4;
//	memcpy(mbuf + *offset, &port, 4);
//	*offset += 4;
//}
//
//static void add_end_options(guint8* mbuf, guint* offset)
//{
//	memset(mbuf + *offset, 0x0, 4);
//	*offset += 4;
//}

static void run_listener(const char* fifo, const gchar* hdhomerun_ip_address, const gchar* hdhomerun_channel)
{
	FILE* fp = NULL;

	if (signal(SIGINT, exit_from_loop) == SIG_ERR) {
		g_warning("Can't set signal handler");
		return;
	}

	if (setup_dumpfile(fifo, &fp) == EXIT_FAILURE) {
		if (fp)
			fclose(fp);
		return;
	}

#ifdef HAVE_LIBCURL
	CURLM* curl_multi_handle = NULL;
	CURL* curl_http_handle = NULL;
	CURLcode res;

	char* hdhomerun_url = NULL;

	curl_callback_context_pcap_t* curl_callback_context_pcap = calloc(1, sizeof(curl_callback_context_pcap_t));

	curl_callback_context_pcap->pcap_fp = fp;

	curl_global_init(CURL_GLOBAL_ALL);
	curl_multi_handle = curl_multi_init();


	/* init the curl session */
	curl_http_handle = curl_easy_init();

	//curl_multi_add_handle(curl_multi_handle, curl_http_handle);

	/* specify URL to get */

	/*
	 *
	 * https://forum.silicondust.com/forum/viewtopic.php?t=74254
	 *
	 */
	hdhomerun_url = g_strdup_printf("http://%s:5004/auto/%s?format=alp-pcap", hdhomerun_ip_address, hdhomerun_channel);
	g_info("hdhomerun_url is: %s", hdhomerun_url);


	//jjustman-2022-12-20 - set to infinite timeout as we won't get a payload response if there is no demod alp data when starting our extcap
	curl_easy_setopt(curl_http_handle, CURLOPT_TIMEOUT, 0L);
	curl_easy_setopt(curl_http_handle, CURLOPT_CONNECTTIMEOUT, 0L);

	g_info("setting CURLOPT_TIMEOUT to 0\n");

	curl_easy_setopt(curl_http_handle, CURLOPT_URL, hdhomerun_url);

	/* send all data to this function  */
	curl_easy_setopt(curl_http_handle, CURLOPT_WRITEFUNCTION, WriteMemoryCallback);

	/* we pass our 'chunk' struct to the callback function */
	curl_easy_setopt(curl_http_handle, CURLOPT_WRITEDATA, (void *)curl_callback_context_pcap);

	/* some servers do not like requests that are made without a user-agent
	 field, so we provide one */
	curl_easy_setopt(curl_http_handle, CURLOPT_USERAGENT, "libcurl-agent/1.0");

	/* get it! */
	res = curl_easy_perform(curl_http_handle);

	/* check for errors */
	if(res != CURLE_OK) {

		g_error("curl_easy_perform() failed: %s\n", curl_easy_strerror(res));
	}	else {
	/*
	 * Now, our chunk.memory points to a memory block that is chunk.size
	 * bytes big and contains the remote file.
	 *
	 * Do something nice with it!
	 */

		g_info("total %lu bytes retrieved\n", curl_callback_context_pcap->total_bytes_received);
	}

	/* cleanup curl stuff */
	curl_easy_cleanup(curl_http_handle);

//	free(chunk.memory);

	/* we are done with libcurl, so clean it up */

	curl_multi_cleanup(curl_multi_handle);


	curl_global_cleanup();

#else

	g_debug("Connection running to: %s, but no libcurl support!", hdhomerun_ip_address);
#endif


	fclose(fp);
}

int main(int argc, char *argv[])
{
	char* err_msg;
	int option_idx = 0;
	int result;
	int ret = EXIT_FAILURE;
	extcap_parameters* extcap_conf = g_new0(extcap_parameters, 1);
	char* help_url;
	char* help_header = NULL;
	char* payload = NULL;
	char* ip_connection_msg = NULL;
	char* channel_connection_msg = NULL;

	gchar* hdhomerun_ip_address = NULL;
	gchar* hdhomerun_channel = NULL;

	/*
	 * Get credential information for later use.
	 */
	g_set_prgname("hdhomerun_alp_manual_ip");
	extcap_log_init(extcap_conf);

	init_process_policies();

	/*
	 * Attempt to get the pathname of the directory containing the
	 * executable file.
	 */
	err_msg = configuration_init(argv[0], "wireshark");
	if (err_msg != NULL) {
		g_warning("Can't get pathname of directory containing the captype program: %s.",
			err_msg);
		g_free(err_msg);
	}

	help_url = data_file_url("hdhomerun_alp.html", application_configuration_environment_prefix());
	extcap_base_set_util_info(extcap_conf, argv[0], HDHOMERUN_ALP_EXTCAP_VERSION_MAJOR, HDHOMERUN_ALP_EXTCAP_VERSION_MINOR, HDHOMERUN_ALP_EXTCAP_VERSION_RELEASE,
		help_url);
	g_free(help_url);

#ifdef HAVE_LIBCURL
	g_info("compiled with libcurl");

#else
	g_warning("Missing libcurl, no HDHomeRun connection will be available!");

#endif

	extcap_base_register_interface(extcap_conf, HDHOMERUN_MANUAL_EXTCAP_INTERFACE, "HDHomeRun ALP remote capture - manual IP", 1, "ATSC3 ALP");

	help_header = g_strdup_printf(
		" %s --extcap-interfaces\n"
		" %s --extcap-interface=%s --extcap-config\n"
		" %s --extcap-interface=%s --hdhomerun_ip_address <device-ip> --hdhomerun_channel %s --fifo myfifo --capture",
		argv[0],
		argv[0], HDHOMERUN_MANUAL_EXTCAP_INTERFACE,
		argv[0], HDHOMERUN_MANUAL_EXTCAP_INTERFACE, HDHOMERUN_DEFAULT_CHANNEL);

	extcap_help_add_header(extcap_conf, help_header);
	g_free(help_header);
	extcap_help_add_option(extcap_conf, "--help", "print this help");
	extcap_help_add_option(extcap_conf, "--version", "print the version");

	ip_connection_msg = g_strdup("IPv4 address of the HDHomeRun tuner to connect to (required)");
	extcap_help_add_option(extcap_conf, "--hdhomerun_ip_address <address>", ip_connection_msg);
	g_free(ip_connection_msg);

	channel_connection_msg = g_strdup_printf("Channel and PLP's to listen to. Defaults to: %s", HDHOMERUN_DEFAULT_CHANNEL);
	extcap_help_add_option(extcap_conf, "--hdhomerun_channel <channel_and_plps>", channel_connection_msg);
	g_free(channel_connection_msg);

	ws_opterr = 0;
	ws_optind = 0;

	if (argc == 1) {
		extcap_help_print(extcap_conf);
		goto end;
	}

	while ((result = ws_getopt_long(argc, argv, ":", longopts, &option_idx)) != -1) {
		switch (result) {

		case OPT_HELP:
			extcap_help_print(extcap_conf);
			ret = EXIT_SUCCESS;
			goto end;

		case OPT_VERSION:
			printf("%s\n", extcap_conf->version);
			goto end;

		case OPT_HDHOMERUN_IP_ADDRESS:
			hdhomerun_ip_address = g_strdup(ws_optarg);
			break;

		case OPT_HDHOMERUN_CHANNEL:
			hdhomerun_channel = g_strdup(ws_optarg);

		break;

//		case OPT_PAYLOAD:
//			g_free(payload);
//			payload = g_strdup(ws_optarg);
//			break;

		case ':':
			/* missing option argument */
			g_warning("Option '%s' requires an argument", argv[ws_optind - 1]);
			break;

		default:
			if (!extcap_base_parse_options(extcap_conf, result - EXTCAP_OPT_LIST_INTERFACES, ws_optarg)) {
				g_warning("Invalid option: %s", argv[ws_optind - 1]);
				goto end;
			}
		}
	}

	extcap_cmdline_debug(argv, argc);

	if (ws_optind != argc) {
		g_warning("Unexpected extra option: %s", argv[ws_optind]);
		goto end;
	}

	if (extcap_base_handle_interface(extcap_conf)) {
		ret = EXIT_SUCCESS;
		goto end;
	}

	if (extcap_conf->show_config) {
		ret = list_config(extcap_conf->interface);
		goto end;
	}

	//

//	if (!payload)
//		payload = g_strdup("data");
//
//	err_msg = ws_init_sockets();
//	if (err_msg != NULL) {
//		g_warning("Error: %s", err_msg);
//		g_free(err_msg);
//		g_warning("%s", please_report_bug());
//		goto end;
//	}

//	if (port == 0)
//		port = UDPDUMP_DEFAULT_PORT;

	if(!extcap_conf->interface) {
		g_error("missing hdhomerun interface address");
		goto end;
	}


	if(!hdhomerun_channel) {
		hdhomerun_channel = g_strdup(HDHOMERUN_DEFAULT_CHANNEL);
	}


	if (extcap_conf->capture)  {
//		g_debug("extcap->interface: %s", extcap_conf->interface);
//
//		hdhomerun_ip_address = g_strdup(extcap_conf->interface);

		ws_in4_addr hdhomerun_addr;
		if (!hdhomerun_ip_address || !ws_inet_pton4(hdhomerun_ip_address, &hdhomerun_addr)) {
			ws_warning("--hdhomerun_ip_address must be the IPv4 address of the HDHomeRun tuner%s%s",
					hdhomerun_ip_address ? ", not " : "", hdhomerun_ip_address ? hdhomerun_ip_address : "");
			g_free(hdhomerun_ip_address);
			goto end;
		}
		run_listener(extcap_conf->fifo, hdhomerun_ip_address, hdhomerun_channel);
		g_free(hdhomerun_ip_address);
	}
end:
	/* clean up stuff */
	extcap_base_cleanup(&extcap_conf);
	g_free(payload);
	return ret;
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 8
 * tab-width: 8
 * indent-tabs-mode: t
 * End:
 *
 * vi: set shiftwidth=8 tabstop=8 noexpandtab:
 * :indentSize=8:tabSize=8:noTabs=false:
 */
