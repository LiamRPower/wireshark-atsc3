/* packet-atsc3-lls.c
 * ATSC 3.0
 * ROUTE Protocol Instantiation dissector
 * Copyright 2022, Jason Justman <jjustman@ngbp.org>
 *
 * Based off of A/331:2022-03. Section 6: LOW LEVEL SIGNALING
 *
 * References:
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/expert.h>
#include <epan/conversation.h>

#include "tvbuff.h"
#include "packet-atsc3-common.h"

#ifdef HAVE_LIBGNUTLS
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/pkcs7.h>
#endif


/*
 * ATSC A/360 trust anchors: the Pearl TV "ATSC3 Root-CA" and the A3SA
 * "ATSC 3.0 Signing CA-2" it issued. Station signing certificates are
 * carried in the CertificationData LLS table and chain up to these.
 */
static const char A360_ROOT_CA_PEM[] = "-----BEGIN CERTIFICATE-----\n"
															 "MIIFZjCCA06gAwIBAgIQfWz8GlbfqolzgvmmywRzPzANBgkqhkiG9w0BAQsFADBM\n"
															 "MQswCQYDVQQGEwJVUzERMA8GA1UEChMIUGVhcmwgVFYxEjAQBgNVBAsTCVJvb3Qg\n"
															 "Q0EtMTEWMBQGA1UEAxMNQVRTQzMgUm9vdC1DQTAgFw0xODA0MTkwMDAwMDBaGA8y\n"
															 "MDY4MDQxODIzNTk1OVowTDELMAkGA1UEBhMCVVMxETAPBgNVBAoTCFBlYXJsIFRW\n"
															 "MRIwEAYDVQQLEwlSb290IENBLTExFjAUBgNVBAMTDUFUU0MzIFJvb3QtQ0EwggIi\n"
															 "MA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDjBJrNXMq6TEy6dAaDi5Rr2nNS\n"
															 "ptvkboa2pVkoSwoCD6+OJ5UPMkclFsdIPfGUnEh/jYw/QwcLNrnwoipFV9+ZDbAj\n"
															 "z/xX0ZC6VKmORvjn3gHJ9oyPjWWPyFR7ybykKoy78XCzlnuFSsd6ishJFi8l31x6\n"
															 "tuu/+la11cBOy8h2oTVznMJFP49xcic/BkEMnPEm5p8sUBVtNUeveu9us3Ugp9X6\n"
															 "k7NA/jiWTpUvRYtpActQGrmj2q8+I9XXxkatS5pcI1XwIwmBBp51PW7244PjV875\n"
															 "0nCP8RRrxTCMCWiQX9RIz4wNU+xw3jTIegCnYn+9K0Shgwnj2hpEede2JCQVAPfZ\n"
															 "nZvKIDCfrF0AnDSCKfArBNRu5RyHypiqIf3dvlfVsfjDhCxLHTtyYUV/ryqpIWxe\n"
															 "tHYe3q6WQrJunG3yQjtmiyprDmsy2SgtrugNjj6BFHbiyIl27mZ9wH4NTr1ZYZAy\n"
															 "QO2O2FASc+ddlSpuVL4WNu7QvKPKsHQ+2bXWWxr1KGOydEwRX6F0gqrMI9Ex7p9N\n"
															 "QeDeMCEkO3siEUeP5GfRFh62bkruJjdDnh1+J86Uiy+kJsa+ZplCsXUGsMWAvYBC\n"
															 "/PX4aKhcQsPHSgQFODbemDHSHJqkttrT0f4YrJVFSZHRo6bief1y4QmPDR5xCWlW\n"
															 "ty/tz9T2kOVLEjFflQIDAQABo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/\n"
															 "BAUwAwEB/zAdBgNVHQ4EFgQUBWnC/LqI8OAc+HJxWAC4ngqAcaYwDQYJKoZIhvcN\n"
															 "AQELBQADggIBAE+hNeww0zMiCyM+5iCNr3HdkkyHuUjCCdHN7ntSMOp9VFtmTW5t\n"
															 "zR9D0hMt5A7gEwwuXH7KabEWueEBOVUqS+cE33M6HBoYNlX57SYPHXgeHNU453+O\n"
															 "/oG6msOAz7O0uwhUXH0UVUZCqbAy7JtRy8AjxqUKl8ulYWaAtHLH+JEsiq1nut80\n"
															 "xAiJLxEOgDK4wkBpmtKV1RjPjeJYwbPaB93KuNbhHJdaelI2uKr5a/uzs/hZfNJ0\n"
															 "Kg+tXTmD69m/x0BBht5LHghpblQ7WNY1lggbPOoExq8kfxigb9OgoUntiVpRj8CP\n"
															 "tUEzulI8HPKNjsqbcUEtT9Dj8VUM7gnEFSvSmwENym1RqR/6VC/lYz80xLA59qb2\n"
															 "B82fJio0SNvmWOIrjutXIDknJ9xK6lc2Tq+FwieIvipfM/rS2O0fdpBP97h4iSWB\n"
															 "0npDuv6Lv3SXkjH01EP+GrmwBzJtsdB3OUtcg3PWNBHUf6Z1O4Gejb5zAUWrbVDX\n"
															 "nxuTYFztc2b/1iI++wcNecIh0YRjxgRP0J0SCtmokLzXO6YkktJGdSQjeIE2sIi9\n"
															 "P7VJdskYHboZk+wySHqCCSlt/f9On5bfsSt4CKgGqjx9SYRD5pYQBHxGbdWGl8Oi\n"
															 "FLQgWEDCLgXyVcLJ/xDJg7K/30FqhoClvivATPOsfZtGcJ+Dra5PM2Z0\n"
															 "-----END CERTIFICATE-----";

/*
 * Intermediate signing ca-2
 *
 *    Issuer: C = US, O = Pearl TV, OU = Root CA-1, CN = ATSC3 Root-CA
        Validity
            Not Before: Sep  8 00:00:00 2021 GMT
            Not After : Sep  8 23:59:59 2030 GMT
        Subject: C = US, O = ATSC 3.0 Security Authority LLC, OU = Signing CA-DC1, CN = ATSC 3.0 Signing CA-2
 */

static const char A360_SIGNING_CA_2_PEM[] = "-----BEGIN CERTIFICATE-----\n"
																			 "MIIF7zCCA9egAwIBAgIQHYHAommgPZqvEoQoWT22uDANBgkqhkiG9w0BAQ0FADBM\n"
																			 "MQswCQYDVQQGEwJVUzERMA8GA1UEChMIUGVhcmwgVFYxEjAQBgNVBAsTCVJvb3Qg\n"
																			 "Q0EtMTEWMBQGA1UEAxMNQVRTQzMgUm9vdC1DQTAeFw0yMTA5MDgwMDAwMDBaFw0z\n"
																			 "MDA5MDgyMzU5NTlaMHAxCzAJBgNVBAYTAlVTMSgwJgYDVQQKEx9BVFNDIDMuMCBT\n"
																			 "ZWN1cml0eSBBdXRob3JpdHkgTExDMRcwFQYDVQQLEw5TaWduaW5nIENBLURDMTEe\n"
																			 "MBwGA1UEAxMVQVRTQyAzLjAgU2lnbmluZyBDQS0yMIIBojANBgkqhkiG9w0BAQEF\n"
																			 "AAOCAY8AMIIBigKCAYEAu7US2OxGzCtEMQZ7FR0fNv6d6hd+x3hV7Uu0H8wso+rX\n"
																			 "br4+WhHmenMLLSS5VT0qchH9Bs8ntS15Ijxvgj8rj1ZzeHY7p9enLp9LnbmC4/Vt\n"
																			 "iRM9W5w4oqCt7rHYG2soYweyoedjyhvXQSZzZPi3gSX5wgjwAINLbPc+1KwL61nP\n"
																			 "Fqwuy8QeEitV9dhR+V5HS3kt7jkIru+aHFvmDhEKRxrZTZ1c1ayEC8AKnwABhTod\n"
																			 "Rpvq14yNuAppStJ71DIIsqZk7H4YcUDSLhbgbGxN6UMWPb+U7zzTIGQBCp297vFC\n"
																			 "OUHjvJvSM5QU3tfZM1QDNkftyIqDohKKBJKQGSODGPOHCkXPPisv9itKaM4gPMh/\n"
																			 "GcZZRwiwt0i+nQwndmleViUGD9LMiDeNnm5z6qIO+YwaV4G+/HKUJ0SpVmA3vH/U\n"
																			 "Pu0Zc0nvk8wvcVZtjdsu6m/ncSMQBjslZ6spgt01OQNGas4ODHyeqt46vdL2MxB8\n"
																			 "bjv0zOa3DwOx2FvbJQnhAgMBAAGjggEnMIIBIzASBgNVHRMBAf8ECDAGAQH/AgEA\n"
																			 "MDUGA1UdIAEB/wQrMCkwCwYJKwYBBAGDlGMCMAwGCisGAQQBg5RjAgEwDAYKKwYB\n"
																			 "BAGDlGMCAjBMBgNVHR8ERTBDMEGgP6A9hjtodHRwOi8vcGtpLWNybC5zeW1hdXRo\n"
																			 "LmNvbS9vZmZsaW5lY2EvUGVhcmxUVkFUU0MzUm9vdENBLmNybDAOBgNVHQ8BAf8E\n"
																			 "BAMCAcYwHQYDVR0OBBYEFKDe/SSQWUgCIZcnf+GWO+KBaMa2MB8GA1UdIwQYMBaA\n"
																			 "FAVpwvy6iPDgHPhycVgAuJ4KgHGmMDgGCCsGAQUFBwEBBCwwKjAoBggrBgEFBQcw\n"
																			 "AYYcaHR0cDovL3BraS1vY3NwLmRpZ2ljZXJ0LmNvbTANBgkqhkiG9w0BAQ0FAAOC\n"
																			 "AgEAEtmDPuS023t4GSaMMtMkPyh8IG5B2HOPtnwjXzf418ar2XCMcaRI7jGk12+V\n"
																			 "POg5S6baCKin+QSgbGonU6mH9eLEhl2fCpRMnM6XhzdplCCj7xMZAHf5AhuCz+M5\n"
																			 "tqaQelVv4WJrWHvMK1Jdw4q6GDtEKxF0cIYXyrinMqR65P2qvjEaJZUNdRSo/yux\n"
																			 "u0UrkbNtuJ9TzQABnY5y7pTgcJOBbGes6bC/VrWurUXDFpeNfybm5PRZE9rlsIIe\n"
																			 "T4J+3i7BGpUdnrPWQrk6NNa6M36XKxe1dh1HptyNXwOPamS5qpw7ewQARlP495uO\n"
																			 "RvAM3p50TN2vtXKLgDQENi+Kmo/E+ORKaLJtgbet0jllhR9L7Gau8DdykvnTHkm2\n"
																			 "/yxB0tDZTbrTRJciPjFHsRXmYQAyQYaod729shWngSgNE08n4RkiVSsSFbhrCXh+\n"
																			 "ZrCF9wBpfCVoDaLemjriVy4SK7Hxmr39XxF66B9fBnGLXMvgyYRymNWPyys5j/wl\n"
																			 "+iZt4KTm5W5iOhdIXaJxOO6b+EFeNZsDi8p52nvi5L5rtxw/1GAIiz39RTGd/w2t\n"
																			 "hKQ+USVa7zY5sllzUBMjepeog/OOPwtbGccP38U6oW8vL00bQGbW5HuWP58qGcY9\n"
																			 "Wk6I1mhinOmrpm1BsHqdYVFDCJZqQK4XMNukaxP6ey6xmJg=\n"
																			 "-----END CERTIFICATE-----";


/* Initialize the protocol and registered fields */
/* ============================================= */

void proto_register_atsc3_lls(void);
void proto_reg_handoff_atsc3_lls(void);

static wmem_array_t* certificate_table = NULL;

#ifdef HAVE_LIBGNUTLS
/*
 * SignedMultiTable signature check (A/360 section 5): a detached CMS
 * SignedData over the table bytes, signed by a station certificate from
 * the CertificationData table, chaining to the A/360 trust anchors.
 * Validity periods are judged at capture time, not now: station signing
 * certificates are short-lived.
 */
#define A360_MAX_CDT_CERTS 16
#define A360_MAX_CHAIN      8

static gnutls_x509_crt_t        a360_root;
static gnutls_x509_crt_t        a360_signing_ca2;
static gnutls_x509_trust_list_t a360_trust_list;
static bool                     a360_trust_loaded;

static gnutls_x509_crt_t
a360_import_pem(const char *pem)
{
    gnutls_x509_crt_t crt;
    gnutls_datum_t d = { (unsigned char *)pem, (unsigned)strlen(pem) };

    if (gnutls_x509_crt_init(&crt) < 0)
        return NULL;
    if (gnutls_x509_crt_import(crt, &d, GNUTLS_X509_FMT_PEM) < 0) {
        gnutls_x509_crt_deinit(crt);
        return NULL;
    }
    return crt;
}

/* CertificationData carries bare base64 DER (no PEM armour) */
static gnutls_x509_crt_t
a360_import_base64(const char *b64)
{
    gnutls_x509_crt_t crt = NULL;
    gsize len = 0;
    guchar *der = g_base64_decode(b64, &len);

    if (der && len > 0 && gnutls_x509_crt_init(&crt) >= 0) {
        gnutls_datum_t d = { der, (unsigned)len };
        if (gnutls_x509_crt_import(crt, &d, GNUTLS_X509_FMT_DER) < 0) {
            gnutls_x509_crt_deinit(crt);
            crt = NULL;
        }
    }
    g_free(der);
    return crt;
}

static bool
a360_load_trust(void)
{
    if (a360_trust_loaded)
        return a360_trust_list != NULL;
    a360_trust_loaded = true;

    a360_root = a360_import_pem(A360_ROOT_CA_PEM);
    a360_signing_ca2 = a360_import_pem(A360_SIGNING_CA_2_PEM);
    if (a360_root && a360_signing_ca2 && gnutls_x509_trust_list_init(&a360_trust_list, 0) >= 0) {
        gnutls_x509_crt_t cas[2] = { a360_root, a360_signing_ca2 };
        /* The list takes ownership of the certificates */
        if (gnutls_x509_trust_list_add_cas(a360_trust_list, cas, 2, 0) == 2)
            return true;
        gnutls_x509_trust_list_deinit(a360_trust_list, 1);
        a360_trust_list = NULL;
        a360_root = a360_signing_ca2 = NULL;
        return false;
    }
    if (a360_root)
        gnutls_x509_crt_deinit(a360_root);
    if (a360_signing_ca2)
        gnutls_x509_crt_deinit(a360_signing_ca2);
    a360_root = a360_signing_ca2 = NULL;
    return false;
}

static void
a360_trust_cleanup(void)
{
    if (a360_trust_list)
        gnutls_x509_trust_list_deinit(a360_trust_list, 1);
    a360_trust_list = NULL;
    a360_root = a360_signing_ca2 = NULL;
    a360_trust_loaded = false;
}

/* NULL if crt is within its validity period at `when`, else why not */
static const char *
a360_check_time(packet_info *pinfo, gnutls_x509_crt_t crt, time_t when)
{
    const char *problem = NULL;

    if (when < gnutls_x509_crt_get_activation_time(crt))
        problem = "certificate not yet valid";
    else if (when > gnutls_x509_crt_get_expiration_time(crt))
        problem = "certificate expired";
    if (!problem)
        return NULL;

    gnutls_datum_t dn = { NULL, 0 };
    const char *why = problem;
    if (gnutls_x509_crt_get_dn3(crt, &dn, 0) >= 0)
        why = wmem_strdup_printf(pinfo->pool, "%s at capture time: %.*s", problem, (int)dn.size, (const char *)dn.data);
    gnutls_free(dn.data);
    return why;
}

/* Is crt the signer named by the CMS SignerInfo? */
static bool
a360_is_signer(gnutls_x509_crt_t crt, const gnutls_pkcs7_signature_info_st *info)
{
    if (info->issuer_keyid.size > 0) {
        uint8_t kid[64];
        size_t kid_len = sizeof(kid);
        unsigned critical;
        return gnutls_x509_crt_get_subject_key_id(crt, kid, &kid_len, &critical) >= 0 &&
               kid_len == info->issuer_keyid.size &&
               memcmp(kid, info->issuer_keyid.data, kid_len) == 0;
    }
    if (info->issuer_dn.size > 0 && info->signer_serial.size > 0) {
        uint8_t serial[64];
        size_t serial_len = sizeof(serial);
        gnutls_datum_t want = { NULL, 0 }, have = { NULL, 0 };
        bool match = false;

        if (gnutls_x509_crt_get_serial(crt, serial, &serial_len) >= 0 &&
            serial_len == info->signer_serial.size &&
            memcmp(serial, info->signer_serial.data, serial_len) == 0 &&
            gnutls_x509_rdn_get2(&info->issuer_dn, &want, 0) >= 0 &&
            gnutls_x509_crt_get_issuer_dn3(crt, &have, 0) >= 0)
            match = want.size == have.size && memcmp(want.data, have.data, want.size) == 0;
        gnutls_free(want.data);
        gnutls_free(have.data);
        return match;
    }
    return false;
}

/* Returns NULL when the signature is valid, otherwise the reason it is not */
static const char *
atsc3_lls_smt_verify(packet_info *pinfo, const uint8_t *payload, unsigned payload_len,
                     const uint8_t *sig, unsigned sig_len)
{
    const char *why = NULL;
    gnutls_pkcs7_t p7 = NULL;
    gnutls_pkcs7_signature_info_st info;
    bool have_info = false;
    gnutls_x509_crt_t certs[A360_MAX_CDT_CERTS];
    unsigned ncerts = 0;
    gnutls_x509_crt_t chain[A360_MAX_CHAIN];
    unsigned nchain = 0;
    gnutls_x509_crt_t signer = NULL;
    time_t when = (time_t)pinfo->abs_ts.secs;
    unsigned status = 0;
    int ret;

    if (!a360_load_trust())
        return "A/360 trust anchors could not be loaded";

    unsigned count = wmem_array_get_count(certificate_table);
    for (unsigned i = 0; i < count && ncerts < A360_MAX_CDT_CERTS; i++) {
        atsc3_lls_certificationdata_certificate_t *c =
            (atsc3_lls_certificationdata_certificate_t *)wmem_array_index(certificate_table, i);
        gnutls_x509_crt_t crt = c ? a360_import_base64((const char *)c->certificate_base64) : NULL;
        if (crt)
            certs[ncerts++] = crt;
    }

    gnutls_datum_t sig_d = { (unsigned char *)sig, sig_len };
    if (gnutls_pkcs7_init(&p7) < 0) {
        why = "out of memory";
        goto out;
    }
    ret = gnutls_pkcs7_import(p7, &sig_d, GNUTLS_X509_FMT_DER);
    if (ret >= 0)
        ret = gnutls_pkcs7_get_signature_info(p7, 0, &info);
    if (ret < 0) {
        why = wmem_strdup_printf(pinfo->pool, "unreadable signature: %s", gnutls_strerror(ret));
        goto out;
    }
    have_info = true;

    for (unsigned i = 0; i < ncerts && !signer; i++)
        if (a360_is_signer(certs[i], &info))
            signer = certs[i];
    if (!signer) {
        why = "signer certificate not found in CertificationData";
        goto out;
    }

    /* The signature over the table bytes (and its signed attributes) */
    gnutls_datum_t data_d = { (unsigned char *)payload, payload_len };
    ret = gnutls_pkcs7_verify_direct(p7, signer, 0, &data_d, GNUTLS_VERIFY_DISABLE_TIME_CHECKS | GNUTLS_VERIFY_DISABLE_TRUSTED_TIME_CHECKS);
    if (ret < 0) {
        why = wmem_strdup_printf(pinfo->pool, "signature: %s", gnutls_strerror(ret));
        goto out;
    }

    /* Chain: the signer, then CertificationData certificates up to an anchor */
    chain[nchain++] = signer;
    while (nchain < A360_MAX_CHAIN) {
        gnutls_x509_crt_t cur = chain[nchain - 1], next = NULL;
        if (gnutls_x509_crt_check_issuer(cur, a360_root) || gnutls_x509_crt_check_issuer(cur, a360_signing_ca2))
            break;
        for (unsigned i = 0; i < ncerts && !next; i++) {
            bool used = false;
            for (unsigned k = 0; k < nchain; k++)
                used |= certs[i] == chain[k];
            if (!used && gnutls_x509_crt_check_issuer(cur, certs[i]))
                next = certs[i];
        }
        if (!next)
            break;
        chain[nchain++] = next;
    }

    ret = gnutls_x509_trust_list_verify_crt2(a360_trust_list, chain, nchain, NULL, 0,
            GNUTLS_VERIFY_DISABLE_TIME_CHECKS | GNUTLS_VERIFY_DISABLE_TRUSTED_TIME_CHECKS,
            &status, NULL);
    if (ret < 0) {
        why = wmem_strdup_printf(pinfo->pool, "certificate chain: %s", gnutls_strerror(ret));
        goto out;
    }
    if (status != 0) {
        gnutls_datum_t txt = { NULL, 0 };
        if (gnutls_certificate_verification_status_print(status, GNUTLS_CRT_X509, &txt, 0) >= 0)
            why = wmem_strndup(pinfo->pool, (const char *)txt.data, txt.size);
        else
            why = "certificate chain not trusted";
        gnutls_free(txt.data);
        goto out;
    }

    /* Validity periods, as of when the packet was captured */
    for (unsigned k = 0; k < nchain && !why; k++)
        why = a360_check_time(pinfo, chain[k], when);
    if (!why && gnutls_x509_crt_check_issuer(chain[nchain - 1], a360_signing_ca2))
        why = a360_check_time(pinfo, a360_signing_ca2, when);
    if (!why)
        why = a360_check_time(pinfo, a360_root, when);

out:
    if (have_info)
        gnutls_pkcs7_signature_info_deinit(&info);
    if (p7)
        gnutls_pkcs7_deinit(p7);
    for (unsigned i = 0; i < ncerts; i++)
        gnutls_x509_crt_deinit(certs[i]);
    return why;
}
#endif /* HAVE_LIBGNUTLS */

static int proto_atsc3_lls = -1;
static int proto_xml = -1;

static int hf_lls_table_id = -1;
static int hf_lls_group_id = -1;
static int hf_lls_group_count_minus1 = -1;
static int hf_lls_table_version = -1;

static int hf_payload = -1;
static int hf_payload_str = -1;

static int hf_lls_signedmultitable_lls_payload_count = -1;
static int hf_lls_signedmultitable_lls_payload_id = -1;
static int hf_lls_signedmultitable_lls_payload_version = -1;
static int hf_lls_signedmultitable_lls_payload_length = -1;
static int hf_lls_signedmultitable_signature_length = -1;
static int hf_lls_signedmultitable_signature_bytes = -1;

static int hf_lls_signedmultitable_signature_valid = -1;
static int hf_lls_signedmultitable_signature_invalid = -1;


static int ett_main = -1;
static int ett_certificationdata = -1;
static int ett_signedmultitable = -1;

static expert_field ei_payload_decompress_failed = EI_INIT;

static dissector_handle_t xml_handle;

static dissector_handle_t atsc3_route_dissector_handle;
static dissector_handle_t atsc3_mmtp_dissector_handle;
static conversation_t* conv_mmt = NULL;


static guint32 added_lls_table_slt_version_conversations = 0;
static gboolean has_added_lls_table_slt_version_conversations = FALSE;

static guint32 added_lls_table_certificationdata_version = 0;
static gboolean has_added_lls_table_certificationdata = FALSE;


static xml_frame_t *__internal_xml_get_first_child_tag(xml_frame_t *frame, const gchar *name)
{
    xml_frame_t *tag = NULL;

    if (!frame)
        return NULL;
    xml_frame_t *xml_item = frame->first_child;
    while (xml_item) {
        if (xml_item->type == XML_FRAME_TAG) {
            if (!name) {  /* get the 1st tag */
                tag = xml_item;
                break;
            } else if (xml_item->name_orig_case && !strcmp(xml_item->name_orig_case, name)) {
                tag = xml_item;
                break;
            }
        }
        xml_item = xml_item->next_sibling;
    }

    return tag;
}


static xml_frame_t *__internal_xml_get_tag(xml_frame_t *frame, const gchar *name)
{
    xml_frame_t *tag = NULL;

    xml_frame_t *xml_item = frame;
    while (xml_item) {
        if (xml_item->type == XML_FRAME_TAG) {
            if (!name) {  /* get the 1st tag */
                tag = xml_item;
                break;
            } else if (xml_item->name_orig_case && !strcmp(xml_item->name_orig_case, name)) {
                tag = xml_item;
                break;
            }
        }
        xml_item = xml_item->next_sibling;
    }

    return tag;
}




/* Code to actually dissect the packets */
/* ==================================== */
static int
dissect_atsc3_lls(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{

	guint32     	lls_table_id = -1;
	guint32     	lls_group_id = -1;
	guint32     	lls_group_count_minus_1 = -1;
    guint32			lls_table_version = -1;


    /* Offset for subpacket dissection */
    guint offset = 0;

    /*
     * LLS is sent *to* UDP port 4937. UDP offers us any packet with 4937 as
     * either port; reject traffic that merely comes *from* it (e.g. an STLTP
     * gateway sending its tunnel from source port 4937).
     */
    if (pinfo->match_uint == pinfo->srcport && pinfo->match_uint != pinfo->destport)
        return 0;

    /* Set up structures needed to add the protocol subtree and manage it */
    proto_item *ti;
    proto_tree *lls_tree;

    /* Make entries in Protocol column and Info column on summary display */
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "ATSC3 LLS");
    col_clear(pinfo->cinfo, COL_INFO);


    /* Create subtree for LLS  */
    ti = proto_tree_add_item(tree, proto_atsc3_lls, tvb, offset, -1, ENC_NA);
    lls_tree = proto_item_add_subtree(ti, ett_main);



 /* Fill the LLS subtree */
	lls_table_id = tvb_get_uint8(tvb, offset);

	proto_tree_add_item_ret_uint(lls_tree, hf_lls_table_id, tvb, offset++, 1, ENC_BIG_ENDIAN, &lls_table_id);
	proto_tree_add_item_ret_uint(lls_tree, hf_lls_group_id, tvb, offset++, 1, ENC_BIG_ENDIAN, &lls_group_id);
	proto_tree_add_item_ret_uint(lls_tree, hf_lls_group_count_minus1, tvb, offset++, 1, ENC_BIG_ENDIAN, &lls_group_count_minus_1);
	proto_tree_add_item_ret_uint(lls_tree, hf_lls_table_version, tvb, offset++, 1, ENC_BIG_ENDIAN, &lls_table_version);


    /* Add the Payload item */
    if (tvb_reported_length(tvb) > offset){
		guint32 lls_table_length = tvb_captured_length_remaining(tvb, offset);

		atsc3_lls_process_table(ti, lls_tree, tvb, pinfo, offset, lls_table_id, lls_group_id, lls_group_count_minus_1, lls_table_version, lls_table_length);

    }

    return tvb_reported_length(tvb);
}


guint atsc3_lls_process_table(proto_item* ti, proto_tree* lls_tree, tvbuff_t *tvb, packet_info *pinfo, guint offset, guint32 lls_table_id, guint32 lls_group_id, guint32 lls_group_count_minus_1, guint32 lls_table_version, guint32 lls_table_length) {

    xml_frame_t*	xml_dissector_frame;

	col_append_fstr(pinfo->cinfo, COL_INFO, "%s: version: %d, ", val_to_str(pinfo->pool, lls_table_id, atsc3_lls_table_strings, "Unknown lls_table_id: %d"), lls_table_version);

	switch(lls_table_id) {

		case ATSC3_LLS_ServiceLocationTable:
		case ATSC3_LLS_RegionRatingTable:
		case ATSC3_LLS_SystemTimeTable:
		case ATSC3_LLS_AdvancedEmergencyAlertingTable:
		case ATSC3_LLS_OnscreenMessageNotification:
		case ATSC3_LLS_UserDefined:
		{

			//uncompress and display

			//col_append_fstr
			tvbuff_t *next_tvb;
			next_tvb = tvb_uncompress_zlib(tvb, offset, lls_table_length);
			if (next_tvb) {
				add_new_data_source(pinfo, next_tvb, "compressed data");
				proto_tree_add_item(lls_tree, hf_payload_str, next_tvb, 0, -1, ENC_STRING);

				if(lls_table_id == 0x01) {
					call_dissector_with_data(xml_handle, next_tvb, pinfo, lls_tree, NULL);

					xml_dissector_frame = (xml_frame_t *)p_get_proto_data(pinfo->pool, pinfo, proto_xml, 0);
					if(xml_dissector_frame == NULL) {
						return tvb_captured_length(tvb);
					} else {

						if(!has_added_lls_table_slt_version_conversations || (has_added_lls_table_slt_version_conversations && added_lls_table_slt_version_conversations != lls_table_version)) {
							atsc3_lls_slt_add_conversations_from_xml_dissector(pinfo->pool, xml_dissector_frame);
							has_added_lls_table_slt_version_conversations = TRUE;
							added_lls_table_slt_version_conversations = lls_table_version;
						}
					}
				} else {
					call_dissector(xml_handle, next_tvb, pinfo, lls_tree);
				}


			} else {
				expert_add_info(pinfo, ti, &ei_payload_decompress_failed);

			}
			offset += lls_table_length;

			break;
		}

		case ATSC3_LLS_CertificationData:
		{

			//Cert

	        proto_tree_add_subtree(lls_tree, tvb, offset, tvb_captured_length_remaining(tvb, offset), ett_certificationdata, NULL, "CertificationData");

	        //jjustman-2022-10-08 - todo - persist into wmem_file_scope for CertificationData.ToBeSignedData.Certificates[n]

	    	tvbuff_t *next_tvb;
			next_tvb = tvb_uncompress_zlib(tvb, offset, lls_table_length);
			if (next_tvb) {
				add_new_data_source(pinfo, next_tvb, "compressed data");
				proto_tree_add_item(lls_tree, hf_payload_str, next_tvb, 0, -1, ENC_STRING);

				call_dissector_with_data(xml_handle, next_tvb, pinfo, lls_tree, NULL);

				xml_dissector_frame = (xml_frame_t *)p_get_proto_data(pinfo->pool, pinfo, proto_xml, 0);
				if(xml_dissector_frame == NULL) {
					return tvb_captured_length(tvb);
				} else {

					if(!has_added_lls_table_certificationdata || (has_added_lls_table_certificationdata && added_lls_table_certificationdata_version != lls_table_version)) {
						//TODO
						atsc3_lls_certificationdata_persist_certificates_from_xml_dissector(xml_dissector_frame);

						has_added_lls_table_certificationdata = TRUE;
						added_lls_table_certificationdata_version = lls_table_version;
					}
				}
			}

			break;
		}

		case ATSC3_LLS_SignedMultiTable:
		{

			guint32 smt_lls_payload_count = 0;
			guint32 smt_signature_length= 0;
			guint	smt_payload_start_tvb_offset = offset;
			guint	smt_payload_end_tvb_offset = 0;

	        proto_tree *signedmultitable_tree = proto_tree_add_subtree(lls_tree, tvb, offset, tvb_captured_length_remaining(tvb, offset), ett_signedmultitable, NULL, "SignedMultiTable");


			proto_tree_add_item_ret_uint(signedmultitable_tree, hf_lls_signedmultitable_lls_payload_count, tvb, offset, 1, ENC_BIG_ENDIAN, &smt_lls_payload_count);
			offset++;

			for(guint32 i=0; i < smt_lls_payload_count; i++) {
				guint32 lls_payload_id_smt = 0;
				guint32 lls_payload_version_smt = 0;
				guint32 lls_payload_length_smt = 0;

		        proto_tree *signedmultitable_instance_tree = proto_tree_add_subtree(signedmultitable_tree, tvb, offset, tvb_captured_length_remaining(tvb, offset), ett_signedmultitable, NULL, "Table");

				proto_tree_add_item_ret_uint(signedmultitable_instance_tree, hf_lls_signedmultitable_lls_payload_id, tvb, offset, 1, ENC_BIG_ENDIAN, &lls_payload_id_smt);
				offset++;
				proto_tree_add_item_ret_uint(signedmultitable_instance_tree, hf_lls_signedmultitable_lls_payload_version, tvb, offset, 1, ENC_BIG_ENDIAN, &lls_payload_version_smt);
				offset++;
				proto_tree_add_item_ret_uint(signedmultitable_instance_tree, hf_lls_signedmultitable_lls_payload_length, tvb, offset, 2, ENC_BIG_ENDIAN, &lls_payload_length_smt);
				offset+=2;

				//offset should be += lls_payload_length_smt
				offset = atsc3_lls_process_table(ti, signedmultitable_instance_tree, tvb, pinfo, offset, lls_payload_id_smt, lls_group_id, lls_group_count_minus_1, lls_payload_version_smt, lls_payload_length_smt);

			}
			smt_payload_end_tvb_offset = offset;

			proto_tree_add_item_ret_uint(signedmultitable_tree, hf_lls_signedmultitable_signature_length, tvb, offset, 2, ENC_BIG_ENDIAN, &smt_signature_length);
			offset+=2;
			proto_tree_add_item(signedmultitable_tree, hf_lls_signedmultitable_signature_bytes, tvb, offset, smt_signature_length, ENC_BIG_ENDIAN);

#ifdef HAVE_LIBGNUTLS
			/* Only verifiable once a CertificationData table has been seen */
			if (certificate_table && smt_payload_end_tvb_offset > smt_payload_start_tvb_offset) {
				guint smt_payload_length = smt_payload_end_tvb_offset - smt_payload_start_tvb_offset;
				const uint8_t *smt_payload = (const uint8_t *)tvb_memdup(pinfo->pool, tvb, smt_payload_start_tvb_offset, smt_payload_length);
				const uint8_t *smt_signature = (const uint8_t *)tvb_memdup(pinfo->pool, tvb, offset, smt_signature_length);
				const char *why = atsc3_lls_smt_verify(pinfo, smt_payload, smt_payload_length, smt_signature, smt_signature_length);
				proto_item *is_cms_valid;

				if (why) {
					is_cms_valid = proto_tree_add_string(signedmultitable_tree, hf_lls_signedmultitable_signature_invalid, tvb, 0, 0,
							wmem_strdup_printf(pinfo->pool, "INVALID (%s)", why));
					col_append_str(pinfo->cinfo, COL_INFO, " CMS: INVALID");
				} else {
					is_cms_valid = proto_tree_add_string(signedmultitable_tree, hf_lls_signedmultitable_signature_valid, tvb, 0, 0, "Valid");
					col_append_str(pinfo->cinfo, COL_INFO, " CMS: Valid");
				}
				proto_item_set_generated(is_cms_valid);
			}
#endif

			break;
		}

		default:
		{
			proto_tree_add_item(lls_tree, hf_payload, tvb, offset, -1, ENC_NA);

			break;
		}

	}
	return offset;
}

void atsc3_lls_slt_add_conversations_from_xml_dissector(wmem_allocator_t *scope, xml_frame_t* xml_dissector_frame) {

	//super-hack: TODO: fixme!

	if (!xml_dissector_frame->first_child)
		return;
	xml_frame_t* slt = xml_dissector_frame->first_child->next_sibling; //xml_get_tag(xml_dissector_frame, "slt");
	xml_frame_t* service = NULL;
	xml_frame_t* broadcastSvcSignaling = NULL;

	if(slt) {

		service = __internal_xml_get_first_child_tag(slt, "Service");

		while(service) {
			broadcastSvcSignaling = __internal_xml_get_first_child_tag(service, "BroadcastSvcSignaling");
			if(broadcastSvcSignaling) {
				int slsProtocol = atsc3_parse_u8(atsc3_xml_attrib_string(scope, broadcastSvcSignaling, "slsProtocol"));
				guint16 slsDestinationPort = atsc3_parse_u16(atsc3_xml_attrib_string(scope, broadcastSvcSignaling, "slsDestinationUdpPort"));

				conversation_t* conv_route = NULL;

				/* Network byte order, as set_address() expects */
				address addr_1;
				ws_in4_addr v4_addr_1 = atsc3_parse_ipv4(atsc3_xml_attrib_string(scope, broadcastSvcSignaling, "slsSourceIpAddress"));
				set_address(&addr_1, AT_IPv4, 4, &v4_addr_1);

				address addr_2;
				ws_in4_addr v4_addr_2 = atsc3_parse_ipv4(atsc3_xml_attrib_string(scope, broadcastSvcSignaling, "slsDestinationIpAddress"));
				set_address(&addr_2, AT_IPv4, 4, &v4_addr_2);

#ifdef __JJ_MATCH_SRC_LLS_IP_ADDR
				if(slsProtocol == 1) {
					// add ROUTE dissector


					conv_route = conversation_new(1, &addr_2, &addr_1, CONVERSATION_UDP, slsDestinationPort, 0, NO_PORT2);

					conversation_add_proto_data(conv_route,  proto_atsc3_route, NULL);
					conversation_set_dissector(conv_route, atsc3_route_dissector_handle);

				} else if(slsProtocol == 2) {
					//add MMT dissector

					//conv_mmt = conversation_new(1, &addr_1, &addr_2, CONVERSATION_UDP, 0, slsDestinationPort, 0);
					conv_mmt = conversation_new(1, &addr_2, &addr_1, CONVERSATION_UDP, slsDestinationPort, 0, NO_PORT2);


					//conv_mmt = conversation_new(1, &addr_1, &addr_2, CONVERSATION_UDP, 52581, slsDestinationPort, 0);
					//, NO_ADDR2 | NO_PORT2);

					conversation_add_proto_data(conv_mmt,  proto_atsc3_mmtp, NULL);
					conversation_set_dissector(conv_mmt, atsc3_mmtp_dissector_handle);

				}
#else


				if(slsProtocol == 1) {
					// add ROUTE dissector


					conv_route = conversation_new(1, &addr_2, NULL, CONVERSATION_UDP, slsDestinationPort, 0, NO_ADDR2 | NO_PORT2);

					conversation_add_proto_data(conv_route,  proto_atsc3_route, NULL);
					conversation_set_dissector(conv_route, atsc3_route_dissector_handle);

				} else if(slsProtocol == 2) {
					//add MMT dissector

					//conv_mmt = conversation_new(1, &addr_1, &addr_2, CONVERSATION_UDP, 0, slsDestinationPort, 0);
					conv_mmt = conversation_new(1, &addr_2, NULL, CONVERSATION_UDP, slsDestinationPort, 0, NO_ADDR2 | NO_PORT2);


					//conv_mmt = conversation_new(1, &addr_1, &addr_2, CONVERSATION_UDP, 52581, slsDestinationPort, 0);
					//, NO_ADDR2 | NO_PORT2);

					conversation_add_proto_data(conv_mmt,  proto_atsc3_mmtp, NULL);
					conversation_set_dissector(conv_mmt, atsc3_mmtp_dissector_handle);

				}

#endif


			}

			service = __internal_xml_get_tag(service->next_sibling, "Service");


		}
	}

}




void atsc3_lls_certificationdata_persist_certificates_from_xml_dissector(xml_frame_t* xml_dissector_frame) {

	//super-hack: TODO: fixme!

	if(certificate_table) {
		wmem_destroy_array(certificate_table);
	}
	certificate_table = wmem_array_new(wmem_file_scope(), sizeof(atsc3_lls_certificationdata_certificate_t));


	if (!xml_dissector_frame->first_child)
		return;
	xml_frame_t* certificationData_element = xml_dissector_frame->first_child->next_sibling; //xml_get_tag(xml_dissector_frame, "slt");
	xml_frame_t* toBeSignedData_element = NULL;

	xml_frame_t* certificate = NULL;

	guint32 certificate_count = 0;

	if(certificationData_element) {

		toBeSignedData_element = __internal_xml_get_first_child_tag(certificationData_element, "ToBeSignedData");

		certificate = __internal_xml_get_first_child_tag(toBeSignedData_element, "Certificates");

		while(certificate) {
			if(certificate && certificate->first_child && certificate->first_child->value && tvb_reported_length(certificate->first_child->value) > 0) {
				tvbuff_t* my_data = certificate->first_child->value;
				atsc3_lls_certificationdata_certificate_t* atsc3_lls_certificationdata_certificate = wmem_new(wmem_file_scope(), atsc3_lls_certificationdata_certificate_t);

				atsc3_lls_certificationdata_certificate->index = certificate_count;
				/* base64 text, as carried */
				atsc3_lls_certificationdata_certificate->certificate_base64 =
					tvb_get_string_enc(wmem_file_scope(), my_data, 0, tvb_reported_length(my_data), ENC_ASCII);

				wmem_array_append(certificate_table, atsc3_lls_certificationdata_certificate, 1);

				certificate_count++;
			}

			certificate = __internal_xml_get_tag(certificate->next_sibling, "Certificates");
		}
	}
}

//un-reference our certificate_table if we we go out of wmem_file_scope()

static bool atsc3_lls_wmem_callback(wmem_allocator_t* wmem_allocator, wmem_cb_event_t wmem_cb_event _U_, void* user_data _U_) {

	if(wmem_allocator == wmem_file_scope()) {
		if(certificate_table) {
			wmem_destroy_array(certificate_table);
		}
		certificate_table = NULL;
	}

	added_lls_table_slt_version_conversations = 0;
	has_added_lls_table_slt_version_conversations = FALSE;

	added_lls_table_certificationdata_version = 0;
	has_added_lls_table_certificationdata = FALSE;


	return TRUE;
}


void proto_register_atsc3_lls(void)
{
    /* Setup ALC header fields */
    static hf_register_info hf_ptr[] = {

        { &hf_lls_table_id,  							{ "LLS Table ID", 				"lls.table_id", 				FT_UINT8, BASE_DEC, VALS(atsc3_lls_table_strings), 0x0, NULL, HFILL }},
		{ &hf_lls_group_id, 							{ "LLS Group ID", 				"lls.group_id",					FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_group_count_minus1, 					{ "LLS Group Count minus1", 	"lls.group_count", 				FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_table_version, 						{ "LLS Table Version", 			"lls.table_version", 			FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},

		{ &hf_payload,      							{ "Payload", 					"lls.table_payload_bytes", 		FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},
        { &hf_payload_str,  							{ "Payload", 					"lls.table_xml", 				FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},

        //smt support
		{ &hf_lls_signedmultitable_lls_payload_count, 	{ "SMT LLS Payload Count", 		"lls.smt.payload_count", 		FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},

		//per-smt payload entity
		{ &hf_lls_signedmultitable_lls_payload_id, 		{ "SMT LLS Payload ID", 		"lls.smt.payload_id", 			FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_signedmultitable_lls_payload_version, { "SMT LLS Payload Version",	"lls.smt.payload_version", 		FT_UINT8, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_signedmultitable_lls_payload_length, 	{ "SMT LLS Payload Length", 	"lls.smt.payload_length", 		FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},

		{ &hf_lls_signedmultitable_signature_length, 	{ "SMT Signature Length", 		"lls.smt.signature_length", 	FT_UINT16, BASE_DEC, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_signedmultitable_signature_bytes, 	{ "SMT Signature Bytes", 		"lls.smt.signature_bytes", 		FT_BYTES, BASE_NONE, NULL, 0x0, NULL, HFILL }},

		{ &hf_lls_signedmultitable_signature_valid, 	{ "SMT Signature CMS", 		"lls.smt.signature_valid", 		FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }},
		{ &hf_lls_signedmultitable_signature_invalid, 	{ "SMT Signature CMS", 		"lls.smt.signature_invalid", 	FT_STRING, BASE_NONE, NULL, 0x0, NULL, HFILL }}



    };

    /* Setup protocol subtree array */
    static gint *ett_ptr[] = {
        &ett_main,
		&ett_certificationdata,
		&ett_signedmultitable
    };


    module_t *module;
    expert_module_t* expert_rmt_alc;

    /* Register the protocol name and description */
    proto_atsc3_lls = proto_register_protocol("ATSC 3.0 LLS", "atsc3-lls", "atsc3-lls");
    register_dissector("atsc3-lls", dissect_atsc3_lls, proto_atsc3_lls);

    /* Register the header fields and subtrees used */
    proto_register_field_array(proto_atsc3_lls, hf_ptr, array_length(hf_ptr));
    proto_register_subtree_array(ett_ptr, array_length(ett_ptr));

    static ei_register_info ei[] = {
        { &ei_payload_decompress_failed, { "lls.decompress_failed", PI_PROTOCOL, PI_WARN, "Unable to decompress LLS payload", EXPFILL }},
    };

    expert_rmt_alc = expert_register_protocol(proto_atsc3_lls);
    expert_register_field_array(expert_rmt_alc, ei, array_length(ei));

    /* Register preferences */
    module = prefs_register_protocol(proto_atsc3_lls, NULL);

    prefs_register_obsolete_preference(module, "default.udp_port.enabled");
//
//    prefs_register_bool_preference(module,
//                                   "lct.codepoint_as_fec_id",
//                                   "LCT Codepoint as FEC Encoding ID",
//                                   "Whether the LCT header Codepoint field should be considered the FEC Encoding ID of carried object",
//                                   &g_codepoint_as_fec_encoding);
//
//    prefs_register_enum_preference(module,
//                                   "lct.ext.192",
//                                   "LCT header extension 192",
//                                   "How to decode LCT header extension 192",
//                                   &g_ext_192,
//                                   enum_lct_ext_192,
//                                   FALSE);
//
//    prefs_register_enum_preference(module,
//                                   "lct.ext.193",
//                                   "LCT header extension 193",
//                                   "How to decode LCT header extension 193",
//                                   &g_ext_193,
//                                   enum_lct_ext_193,
//                                   FALSE);




	wmem_register_callback(wmem_file_scope(), atsc3_lls_wmem_callback, NULL);
#ifdef HAVE_LIBGNUTLS
	register_shutdown_routine(a360_trust_cleanup);
#endif
}

void proto_reg_handoff_atsc3_lls(void)
{
    dissector_handle_t handle;

    handle = create_dissector_handle(dissect_atsc3_lls, proto_atsc3_lls);

    //dissector_add_uint("ip.dst", ATSC3_LLS_IP_ADDRESS_UINT, handle);
    dissector_add_uint_with_preference("udp.port", ATSC3_LLS_UDP_PORT, handle);


    //    dissector_add_for_decode_as_with_preference("udp.port", handle);
    xml_handle = find_dissector_add_dependency("xml", proto_atsc3_lls);
    proto_xml = dissector_handle_get_protocol_index(xml_handle);


    atsc3_route_dissector_handle = find_dissector_add_dependency("atsc3-route", proto_atsc3_lls);
    atsc3_mmtp_dissector_handle = find_dissector_add_dependency("atsc3-mmtp", proto_atsc3_lls);


//	rmt_lct_handle = find_dissector_add_dependency("atsc3-lct", proto_atsc3_route);
//    rmt_fec_handle = find_dissector_add_dependency("atsc3-fec", proto_atsc3_route);
}

/*
 * Editor modelines - https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * ex: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
