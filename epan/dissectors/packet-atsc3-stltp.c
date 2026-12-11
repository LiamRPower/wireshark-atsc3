/* packet-atsc3-stltp.c
 * Routines for ATSC 3.0 STL Transport Protocol (STLTP) dissection
 *
 * Original STLTP outer/inner header dissector:
 *   Copyright 2022, Jason Justman <jjustman@ngbp.org>
 * Tunnel, baseband packet and ALP stream reassembly:
 *   Copyright 2026, Liam Power <liam@liampower.net>
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * References:
 *   ATSC A/324 Scheduler / Studio to Transmitter Link
 *   ATSC A/322 Physical Layer Protocol (baseband packet format)
 *   ATSC A/330 Link-Layer Protocol (ALP)
 *
 * Layering, outermost first:
 *
 *   UDP
 *    -> outer RTP "tunnel" header (payload type 97, STLTP).  The SSRC field
 *       is replaced by protocol_version/redundancy/number_of_channels and
 *       packet_offset.  The tunnel payload is a byte stream of complete
 *       inner IPv4/UDP/RTP packets; when the marker bit is set,
 *       packet_offset is the offset, from the start of the payload, of the
 *       first inner packet that begins in this payload.
 *    -> inner IPv4/UDP/RTP packets, one stream per destination port:
 *         30000 + n  baseband packets for PLP n (payload type 78)
 *         30064      preamble (payload type 77)
 *         30065      timing and management (payload type 76)
 *       A data unit (baseband packet, preamble, T&M packet) starts in the
 *       inner RTP packet with the marker bit set.  For baseband packets the
 *       inner SSRC field carries the unit length; for preamble and T&M
 *       packets it is zero and the length is carried at the start of the
 *       unit.
 *    -> baseband packets: a short header whose pointer field gives the
 *       offset of the first ALP packet that begins in the payload (8191:
 *       none), followed by a continuous ALP byte stream per PLP.
 *    -> ALP packets, dissected by the ALP dissector (-> IP -> UDP -> LLS,
 *       ROUTE, MMTP, ...).
 *
 * Every layer is reassembled in order on the first pass; the ALP packets
 * (and the small preamble / T&M units) completed in a frame are saved with
 * that frame so it can be dissected again in any order.
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/expert.h>
#include <epan/conversation.h>
#include <epan/proto_data.h>
#include <epan/to_str.h>
#include <wsutil/pint.h>

#include "packet-atsc3-common.h"

void proto_register_atsc3_stltp(void);
void proto_reg_handoff_atsc3_stltp(void);

static int proto_atsc3_stltp;

static dissector_handle_t stltp_handle;
static dissector_handle_t alp_handle;

/* Inner stream destination ports (A/324) */
#define STLTP_INNER_PORT_BBP_BASE   30000
#define STLTP_INNER_PORT_BBP_MAX    30063
#define STLTP_INNER_PORT_PREAMBLE   30064
#define STLTP_INNER_PORT_TMP        30065
#define STLTP_INNER_PORT_MAX        30080

/* Baseband packet pointer value meaning "no ALP packet starts here" */
#define STLTP_BBP_POINTER_NONE      8191

#define STLTP_RTP_HDR_LEN           12

/* Real streams complete well under 10 ALP packets per frame; stop dissecting
 * beyond this so a corrupt stream cannot exhaust the protocol layer limit. */
#define STLTP_MAX_ALP_PER_FRAME     64

/* Preferences */
static bool stltp_pref_reassemble = true;

/* Outer header fields */
static int hf_stltp_version;
static int hf_stltp_padding;
static int hf_stltp_extension;
static int hf_stltp_csrc_count;
static int hf_stltp_marker;
static int hf_stltp_payload_type;
static int hf_stltp_seq;
static int hf_stltp_timestamp;
static int hf_stltp_timestamp_min_seconds;
static int hf_stltp_timestamp_min_fraction;
static int hf_stltp_protocol_version;
static int hf_stltp_redundancy;
static int hf_stltp_number_of_channels;
static int hf_stltp_reserved;
static int hf_stltp_packet_offset;
static int hf_stltp_payload;

/* Inner packet fields (generated: the packet may span several frames) */
static int hf_stltp_inner;
static int hf_stltp_inner_src;
static int hf_stltp_inner_dst;
static int hf_stltp_inner_srcport;
static int hf_stltp_inner_dstport;
static int hf_stltp_inner_payload_type;
static int hf_stltp_inner_marker;
static int hf_stltp_inner_seq;
static int hf_stltp_inner_timestamp;
static int hf_stltp_inner_ssrc;
static int hf_stltp_inner_payload_length;

/* Reassembled data unit fields */
static int hf_stltp_unit;
static int hf_stltp_unit_length;
static int hf_stltp_plp;
static int hf_stltp_bbp_mode;
static int hf_stltp_bbp_pointer;
static int hf_stltp_bbp_ofi;
static int hf_stltp_bbp_ext_type;
static int hf_stltp_bbp_ext_length;
static int hf_stltp_bbp_alp_count;
static int hf_stltp_unit_data;

static int ett_stltp;
static int ett_stltp_outer;
static int ett_stltp_inner;
static int ett_stltp_unit;

static expert_field ei_stltp_outer_seq_gap;
static expert_field ei_stltp_outer_unsynced;
static expert_field ei_stltp_outer_bad_offset;
static expert_field ei_stltp_inner_lost_sync;
static expert_field ei_stltp_inner_malformed;
static expert_field ei_stltp_inner_seq_gap;
static expert_field ei_stltp_unit_length;
static expert_field ei_stltp_bbp_malformed;
static expert_field ei_stltp_alp_lost_sync;
static expert_field ei_stltp_alp_too_many;

static const value_string stltp_bbp_ofi_vals[] = {
    { 0, "No extension" },
    { 1, "Short extension" },
    { 2, "Long extension" },
    { 3, "Mixed extension" },
    { 0, NULL }
};

static const value_string stltp_bbp_ext_type_vals[] = {
    { 0, "Counter" },
    { 7, "Padding" },
    { 0, NULL }
};

/* ------------------------------------------------------------------------
 * Growable byte buffer in file scope, consumed from the front.
 */
typedef struct {
    uint8_t *data;
    unsigned start;
    unsigned end;
    unsigned cap;
} stltp_buf_t;

static inline unsigned
buf_len(const stltp_buf_t *b)
{
    return b->end - b->start;
}

static inline const uint8_t *
buf_ptr(const stltp_buf_t *b)
{
    return b->data + b->start;
}

static void
buf_reset(stltp_buf_t *b)
{
    b->start = b->end = 0;
}

static void
buf_append(stltp_buf_t *b, const uint8_t *src, unsigned n)
{
    if (n == 0)
        return;
    if (b->start > 0 && b->end + n > b->cap) {
        /* Compact before growing */
        memmove(b->data, b->data + b->start, b->end - b->start);
        b->end -= b->start;
        b->start = 0;
    }
    if (b->end + n > b->cap) {
        unsigned cap = b->cap ? b->cap : 4096;
        while (cap < b->end + n)
            cap *= 2;
        b->data = (uint8_t *)wmem_realloc(wmem_file_scope(), b->data, cap);
        b->cap = cap;
    }
    memcpy(b->data + b->end, src, n);
    b->end += n;
}

static void
buf_consume(stltp_buf_t *b, unsigned n)
{
    b->start += n;
    if (b->start >= b->end)
        buf_reset(b);
}

/* ------------------------------------------------------------------------
 * Reassembly state (first pass only).
 */
typedef struct {
    /* Inner RTP sequence tracking */
    bool     have_seq;
    uint16_t last_seq;
    /* Data unit being reassembled */
    bool     in_unit;
    uint32_t unit_len;
    uint8_t  unit_pt;
    stltp_buf_t unit;
    /* ALP byte stream (baseband packet streams only) */
    bool     alp_synced;
    stltp_buf_t alp;
} stltp_inner_stream_t;

typedef struct {
    bool     have_seq;
    uint16_t last_seq;
    bool     synced;
    stltp_buf_t inner;          /* partial inner IPv4 packet(s) */
    wmem_map_t *streams;        /* (inner dst addr, port) -> stltp_inner_stream_t */
} stltp_tunnel_t;

/* ------------------------------------------------------------------------
 * Per-frame results, saved on the first pass.
 */
typedef enum {
    STLTP_ITEM_INNER,           /* an inner packet completed in this frame */
    STLTP_ITEM_UNIT,            /* a data unit completed in this frame */
    STLTP_ITEM_ALP,             /* an ALP packet completed in this frame */
    STLTP_ITEM_EVENT            /* a reassembly problem */
} stltp_item_type_t;

typedef enum {
    STLTP_EV_OUTER_SEQ_GAP,
    STLTP_EV_OUTER_UNSYNCED,
    STLTP_EV_OUTER_BAD_OFFSET,
    STLTP_EV_INNER_LOST_SYNC,
    STLTP_EV_INNER_MALFORMED,
    STLTP_EV_INNER_SEQ_GAP,
    STLTP_EV_UNIT_TRUNCATED,
    STLTP_EV_UNIT_OVERRUN,
    STLTP_EV_BBP_MALFORMED,
    STLTP_EV_ALP_LOST_SYNC
} stltp_event_t;

typedef struct {
    stltp_item_type_t type;
    union {
        struct {
            uint32_t src, dst;
            uint16_t srcport, dstport;
            uint8_t  pt;
            bool     marker;
            uint16_t seq;
            uint32_t timestamp;
            uint32_t ssrc;
            uint32_t payload_len;
        } inner;
        struct {
            uint8_t  pt;
            uint16_t port;
            uint32_t length;
            /* baseband packets */
            uint8_t  mode;
            uint16_t pointer;
            uint8_t  ofi;
            uint8_t  ext_type;
            uint16_t ext_len;
            uint32_t alp_count;
            /* preamble / T&M / other small units: copy of the data */
            uint8_t *data;
        } unit;
        struct {
            uint8_t  plp;
            uint32_t length;
            uint8_t *data;
        } alp;
        struct {
            stltp_event_t code;
            uint32_t a, b;
        } event;
    } u;
} stltp_item_t;

typedef struct {
    wmem_array_t *items;
} stltp_frame_t;

/* Context for processing one frame on the first pass */
typedef struct {
    stltp_tunnel_t *tunnel;
    stltp_frame_t  *frame;
    uint32_t        alp_count_in_unit;
} stltp_ctx_t;

static stltp_item_t *
add_item(stltp_ctx_t *ctx, stltp_item_type_t type)
{
    stltp_item_t item;
    memset(&item, 0, sizeof item);
    item.type = type;
    if (!ctx->frame->items)
        ctx->frame->items = wmem_array_new(wmem_file_scope(), sizeof(stltp_item_t));
    wmem_array_append_one(ctx->frame->items, item);
    return (stltp_item_t *)wmem_array_index(ctx->frame->items,
            wmem_array_get_count(ctx->frame->items) - 1);
}

static void
add_event(stltp_ctx_t *ctx, stltp_event_t code, uint32_t a, uint32_t b)
{
    stltp_item_t *it = add_item(ctx, STLTP_ITEM_EVENT);
    it->u.event.code = code;
    it->u.event.a = a;
    it->u.event.b = b;
}

/* ------------------------------------------------------------------------
 * ALP stream
 */

/*
 * Total length of the ALP packet at the start of buf, 0 if more bytes are
 * needed to tell, or -1 if this cannot be an ALP packet.
 */
static int
alp_packet_length(const uint8_t *b, unsigned len)
{
    unsigned hl, length;
    bool sif = false, hef = false;

    if (len < 1)
        return 0;
    unsigned ptype = b[0] >> 5;

    if (ptype == 7) {
        /* MPEG-2 TS: NUMTS(4) AHF(1), optional HDM/DNP byte, 187-byte packets */
        unsigned numts = (b[0] >> 1) & 0x0F;
        if (numts == 0)
            numts = 16;
        return (int)(1 + (b[0] & 0x01) + numts * 187);
    }
    if (ptype == 1 || ptype == 3 || ptype == 5)
        return -1;      /* reserved packet types */
    if (len < 2)
        return 0;

    bool pc = (b[0] & 0x10) != 0;
    bool hm_sc = (b[0] & 0x08) != 0;
    length = ((unsigned)(b[0] & 0x07) << 8) | b[1];
    hl = 2;

    if (!pc) {
        if (hm_sc) {
            /* single packet with additional header */
            if (len < 3)
                return 0;
            length |= (unsigned)(b[2] >> 3) << 11;
            sif = (b[2] & 0x02) != 0;
            hef = (b[2] & 0x01) != 0;
            hl = 3;
        }
    } else if (!hm_sc) {
        /* segment */
        if (len < 3)
            return 0;
        sif = (b[2] & 0x02) != 0;
        hef = (b[2] & 0x01) != 0;
        hl = 3;
    } else {
        /* concatenation: count+1 12-bit component lengths, byte aligned */
        if (len < 3)
            return 0;
        length |= (unsigned)(b[2] >> 4) << 11;
        unsigned count = (b[2] >> 1) & 0x07;
        sif = (b[2] & 0x01) != 0;
        hl = 3 + ((count + 1) * 12 + 7) / 8;
    }
    if (sif)
        hl += 1;
    if (hef) {
        if (len < hl + 2)
            return 0;
        hl += 2 + (unsigned)b[hl + 1] + 1;
    }
    if (ptype == 4)
        hl += 5;        /* signalling information header */
    if (ptype == 0 && !pc && length < 20)
        return -1;      /* an IPv4 packet needs at least its header */
    return (int)(hl + length);
}

static void
alp_drain(stltp_ctx_t *ctx, stltp_inner_stream_t *s, uint8_t plp)
{
    while (s->alp_synced && buf_len(&s->alp) > 0) {
        int l = alp_packet_length(buf_ptr(&s->alp), buf_len(&s->alp));
        if (l < 0) {
            add_event(ctx, STLTP_EV_ALP_LOST_SYNC, plp, buf_ptr(&s->alp)[0]);
            s->alp_synced = false;
            buf_reset(&s->alp);
            return;
        }
        if (l == 0 || (unsigned)l > buf_len(&s->alp))
            return;     /* wait for more */
        if (stltp_pref_reassemble) {
            stltp_item_t *it = add_item(ctx, STLTP_ITEM_ALP);
            it->u.alp.plp = plp;
            it->u.alp.length = (uint32_t)l;
            it->u.alp.data = (uint8_t *)wmem_memdup(wmem_file_scope(), buf_ptr(&s->alp), (size_t)l);
        }
        ctx->alp_count_in_unit++;
        buf_consume(&s->alp, (unsigned)l);
    }
}

/* Feed one baseband packet payload into the PLP's ALP stream */
static void
alp_feed(stltp_ctx_t *ctx, stltp_inner_stream_t *s, uint8_t plp,
         const uint8_t *payload, unsigned len, unsigned pointer)
{
    if (pointer == STLTP_BBP_POINTER_NONE) {
        /* No packet starts here: everything continues the current packet */
        if (s->alp_synced) {
            buf_append(&s->alp, payload, len);
            alp_drain(ctx, s, plp);
        }
        return;
    }
    if (s->alp_synced) {
        /* Bytes before the pointer finish the packet in progress */
        buf_append(&s->alp, payload, pointer);
        alp_drain(ctx, s, plp);
        if (buf_len(&s->alp) != 0) {
            add_event(ctx, STLTP_EV_ALP_LOST_SYNC, plp, buf_len(&s->alp));
        }
    }
    buf_reset(&s->alp);
    s->alp_synced = true;
    buf_append(&s->alp, payload + pointer, len - pointer);
    alp_drain(ctx, s, plp);
}

/* ------------------------------------------------------------------------
 * Data units
 */
static void
unit_complete(stltp_ctx_t *ctx, stltp_inner_stream_t *s, uint16_t port,
              const uint8_t *data, uint32_t len)
{
    stltp_item_t *it = add_item(ctx, STLTP_ITEM_UNIT);
    it->u.unit.pt = s->unit_pt;
    it->u.unit.port = port;
    it->u.unit.length = len;

    if (s->unit_pt != ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_BASEBAND_PACKET) {
        /* Preamble, T&M and the like are small: keep them for display */
        it->u.unit.data = (uint8_t *)wmem_memdup(wmem_file_scope(), data, len);
        return;
    }

    /* Baseband packet header (A/322 5.2) */
    unsigned hl, pointer;
    uint8_t ofi = 0, ext_type = 0;
    unsigned ext_len = 0;
    uint8_t plp = (uint8_t)(port - STLTP_INNER_PORT_BBP_BASE);

    if (len < 1)
        goto malformed;
    it->u.unit.mode = data[0] >> 7;
    pointer = data[0] & 0x7F;
    hl = 1;
    if (it->u.unit.mode) {
        if (len < 2)
            goto malformed;
        pointer |= (unsigned)(data[1] >> 2) << 7;
        ofi = data[1] & 0x03;
        hl = 2;
        if (ofi == 1) {
            if (len < 3)
                goto malformed;
            ext_type = data[2] >> 5;
            ext_len = data[2] & 0x1F;
            hl = 3 + ext_len;
        } else if (ofi >= 2) {
            if (len < 4)
                goto malformed;
            ext_type = data[2] >> 5;
            ext_len = (unsigned)(data[2] & 0x1F) | ((unsigned)data[3] << 5);
            hl = 4 + ext_len;
        }
    }
    it->u.unit.pointer = (uint16_t)pointer;
    it->u.unit.ofi = ofi;
    it->u.unit.ext_type = ext_type;
    it->u.unit.ext_len = (uint16_t)ext_len;

    if (hl > len || (pointer != STLTP_BBP_POINTER_NONE && hl + pointer > len))
        goto malformed;

    ctx->alp_count_in_unit = 0;
    alp_feed(ctx, s, plp, data + hl, len - hl, pointer);
    /* `it` may have moved when items were appended: look it up again */
    {
        unsigned n = wmem_array_get_count(ctx->frame->items);
        for (unsigned i = n; i-- > 0; ) {
            stltp_item_t *u = (stltp_item_t *)wmem_array_index(ctx->frame->items, i);
            if (u->type == STLTP_ITEM_UNIT) {
                u->u.unit.alp_count = ctx->alp_count_in_unit;
                break;
            }
        }
    }
    return;

malformed:
    add_event(ctx, STLTP_EV_BBP_MALFORMED, plp, len);
    s->alp_synced = false;
    buf_reset(&s->alp);
}

/* Length of the data unit that starts in this inner packet */
static uint32_t
unit_length(uint8_t pt, uint32_t ssrc, const uint8_t *payload, unsigned len)
{
    if (ssrc != 0)
        return ssrc;
    if (len >= 2) {
        uint32_t l = pntohu16(payload);
        if (pt == ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_TIMING_AND_MANAGEMENT)
            return l;               /* length includes itself */
        if (pt == ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_PREAMBLE)
            return l + 4;           /* length field + content + CRC-16 */
    }
    return len;                     /* unknown: one inner packet */
}

static void
inner_stream_lost(stltp_inner_stream_t *s)
{
    s->in_unit = false;
    buf_reset(&s->unit);
    s->alp_synced = false;
    buf_reset(&s->alp);
}

/* ------------------------------------------------------------------------
 * Inner IPv4/UDP/RTP packets
 */
static void
inner_packet(stltp_ctx_t *ctx, const uint8_t *p, unsigned len)
{
    unsigned ihl = (p[0] & 0x0F) * 4u;

    if (ihl < 20 || len < ihl + 8 + STLTP_RTP_HDR_LEN || p[9] != 17) {
        add_event(ctx, STLTP_EV_INNER_MALFORMED, len, p[9]);
        return;
    }
    const uint8_t *udp = p + ihl;
    unsigned udp_len = pntohu16(udp + 4);
    if (udp_len < 8 + STLTP_RTP_HDR_LEN || ihl + udp_len > len) {
        add_event(ctx, STLTP_EV_INNER_MALFORMED, len, udp_len);
        return;
    }
    const uint8_t *rtp = udp + 8;
    unsigned rtp_len = udp_len - 8;
    unsigned rtp_hl = STLTP_RTP_HDR_LEN + (rtp[0] & 0x0F) * 4u;
    if ((rtp[0] & 0x10) && rtp_len >= rtp_hl + 4)
        rtp_hl += 4 + pntohu16(rtp + rtp_hl + 2) * 4u;
    unsigned payload_len = rtp_len > rtp_hl ? rtp_len - rtp_hl : 0;
    if ((rtp[0] & 0x20) && payload_len > 0 && rtp[rtp_len - 1] <= payload_len)
        payload_len -= rtp[rtp_len - 1];
    const uint8_t *payload = rtp + rtp_hl;

    stltp_item_t *it = add_item(ctx, STLTP_ITEM_INNER);
    it->u.inner.src = pntohu32(p + 12);
    it->u.inner.dst = pntohu32(p + 16);
    it->u.inner.srcport = pntohu16(udp);
    it->u.inner.dstport = pntohu16(udp + 2);
    it->u.inner.marker = (rtp[1] & 0x80) != 0;
    it->u.inner.pt = rtp[1] & 0x7F;
    it->u.inner.seq = pntohu16(rtp + 2);
    it->u.inner.timestamp = pntohu32(rtp + 4);
    it->u.inner.ssrc = pntohu32(rtp + 8);
    it->u.inner.payload_len = payload_len;

    uint16_t port = it->u.inner.dstport;
    bool marker = it->u.inner.marker;
    uint8_t pt = it->u.inner.pt;
    uint16_t seq = it->u.inner.seq;
    uint32_t ssrc = it->u.inner.ssrc;

    /* Find this inner stream's state */
    uint64_t key = ((uint64_t)it->u.inner.dst << 16) | port;
    stltp_inner_stream_t *s = (stltp_inner_stream_t *)wmem_map_lookup(ctx->tunnel->streams, &key);
    if (!s) {
        uint64_t *k = wmem_new(wmem_file_scope(), uint64_t);
        *k = key;
        s = wmem_new0(wmem_file_scope(), stltp_inner_stream_t);
        wmem_map_insert(ctx->tunnel->streams, k, s);
    }

    if (s->have_seq && seq != (uint16_t)(s->last_seq + 1)) {
        add_event(ctx, STLTP_EV_INNER_SEQ_GAP, port, (uint16_t)(seq - s->last_seq - 1));
        inner_stream_lost(s);
    }
    s->have_seq = true;
    s->last_seq = seq;

    if (marker) {
        if (s->in_unit)
            add_event(ctx, STLTP_EV_UNIT_TRUNCATED, buf_len(&s->unit), s->unit_len);
        s->in_unit = true;
        s->unit_pt = pt;
        s->unit_len = unit_length(pt, ssrc, payload, payload_len);
        buf_reset(&s->unit);
    } else if (!s->in_unit) {
        return;         /* waiting for the start of a unit */
    }
    buf_append(&s->unit, payload, payload_len);

    if (buf_len(&s->unit) >= s->unit_len) {
        if (buf_len(&s->unit) > s->unit_len)
            add_event(ctx, STLTP_EV_UNIT_OVERRUN, buf_len(&s->unit), s->unit_len);
        s->in_unit = false;
        unit_complete(ctx, s, port, buf_ptr(&s->unit), s->unit_len);
        buf_reset(&s->unit);
    }
}

/* Process inner packets that are complete in the tunnel buffer */
static void
inner_drain(stltp_ctx_t *ctx)
{
    stltp_tunnel_t *t = ctx->tunnel;

    while (t->synced && buf_len(&t->inner) >= 20) {
        const uint8_t *p = buf_ptr(&t->inner);
        unsigned total = pntohu16(p + 2);
        if ((p[0] >> 4) != 4 || total < 20 + 8 + STLTP_RTP_HDR_LEN) {
            add_event(ctx, STLTP_EV_INNER_LOST_SYNC, p[0], total);
            t->synced = false;
            buf_reset(&t->inner);
            return;
        }
        if (buf_len(&t->inner) < total)
            return;
        inner_packet(ctx, p, total);
        buf_consume(&t->inner, total);
    }
}

/* First-pass processing of one tunnel packet payload */
static void
tunnel_process(stltp_ctx_t *ctx, uint16_t seq, bool marker, unsigned packet_offset,
               const uint8_t *payload, unsigned len)
{
    stltp_tunnel_t *t = ctx->tunnel;

    if (t->have_seq && seq != (uint16_t)(t->last_seq + 1)) {
        add_event(ctx, STLTP_EV_OUTER_SEQ_GAP, t->last_seq, seq);
        t->synced = false;
        buf_reset(&t->inner);
    }
    t->have_seq = true;
    t->last_seq = seq;

    if (marker) {
        if (packet_offset > len) {
            add_event(ctx, STLTP_EV_OUTER_BAD_OFFSET, packet_offset, len);
            t->synced = false;
            buf_reset(&t->inner);
            return;
        }
        if (t->synced) {
            buf_append(&t->inner, payload, packet_offset);
            inner_drain(ctx);
            if (t->synced && buf_len(&t->inner) != 0)
                add_event(ctx, STLTP_EV_INNER_LOST_SYNC, 0, buf_len(&t->inner));
        }
        buf_reset(&t->inner);
        t->synced = true;
        buf_append(&t->inner, payload + packet_offset, len - packet_offset);
    } else if (t->synced) {
        buf_append(&t->inner, payload, len);
    } else {
        add_event(ctx, STLTP_EV_OUTER_UNSYNCED, 0, 0);
        return;
    }
    inner_drain(ctx);
}

/* ------------------------------------------------------------------------
 * Display
 */
static const char *
inner_port_name(uint16_t port)
{
    if (port >= STLTP_INNER_PORT_BBP_BASE && port <= STLTP_INNER_PORT_BBP_MAX)
        return "Baseband Packets";
    if (port == STLTP_INNER_PORT_PREAMBLE)
        return "Preamble";
    if (port == STLTP_INNER_PORT_TMP)
        return "Timing and Management";
    return "Unknown stream";
}

static void
show_event(packet_info *pinfo, proto_item *ti, const stltp_item_t *it)
{
    uint32_t a = it->u.event.a, b = it->u.event.b;

    switch (it->u.event.code) {
    case STLTP_EV_OUTER_SEQ_GAP:
        expert_add_info_format(pinfo, ti, &ei_stltp_outer_seq_gap,
                "Tunnel sequence gap: expected %u, got %u (%u lost)",
                (uint16_t)(a + 1), b, (uint16_t)(b - a - 1));
        break;
    case STLTP_EV_OUTER_UNSYNCED:
        expert_add_info(pinfo, ti, &ei_stltp_outer_unsynced);
        break;
    case STLTP_EV_OUTER_BAD_OFFSET:
        expert_add_info_format(pinfo, ti, &ei_stltp_outer_bad_offset,
                "Packet offset %u is beyond the %u-byte payload", a, b);
        break;
    case STLTP_EV_INNER_LOST_SYNC:
        expert_add_info_format(pinfo, ti, &ei_stltp_inner_lost_sync,
                "Inner packet stream lost sync (%u bytes discarded)", b);
        break;
    case STLTP_EV_INNER_MALFORMED:
        expert_add_info_format(pinfo, ti, &ei_stltp_inner_malformed,
                "Malformed inner packet (length %u)", a);
        break;
    case STLTP_EV_INNER_SEQ_GAP:
        expert_add_info_format(pinfo, ti, &ei_stltp_inner_seq_gap,
                "Inner stream %u (%s): %u packet(s) lost", a, inner_port_name((uint16_t)a), b);
        break;
    case STLTP_EV_UNIT_TRUNCATED:
        expert_add_info_format(pinfo, ti, &ei_stltp_unit_length,
                "Data unit truncated: %u of %u bytes received before the next unit started", a, b);
        break;
    case STLTP_EV_UNIT_OVERRUN:
        expert_add_info_format(pinfo, ti, &ei_stltp_unit_length,
                "Data unit overrun: %u bytes received, length is %u", a, b);
        break;
    case STLTP_EV_BBP_MALFORMED:
        expert_add_info_format(pinfo, ti, &ei_stltp_bbp_malformed,
                "Malformed baseband packet (PLP %u, length %u)", a, b);
        break;
    case STLTP_EV_ALP_LOST_SYNC:
        expert_add_info_format(pinfo, ti, &ei_stltp_alp_lost_sync,
                "ALP stream for PLP %u lost sync; resynchronizing at the next baseband packet pointer", a);
        break;
    }
}

static void
show_inner(proto_tree *tree, tvbuff_t *tvb, const stltp_item_t *it)
{
    proto_item *ti;
    proto_tree *t;
    const char *pt_name = val_to_str_const(it->u.inner.pt,
            atsc3_stltp_ctp_inner_payload_type_mapping, "Unknown");

    ti = proto_tree_add_none_format(tree, hf_stltp_inner, tvb, 0, 0,
            "Inner packet: %s, port %u, seq %u%s, %u bytes",
            pt_name, it->u.inner.dstport, it->u.inner.seq,
            it->u.inner.marker ? ", marker" : "", it->u.inner.payload_len);
    proto_item_set_generated(ti);
    t = proto_item_add_subtree(ti, ett_stltp_inner);
    proto_item_set_generated(proto_tree_add_ipv4(t, hf_stltp_inner_src, tvb, 0, 0, g_htonl(it->u.inner.src)));
    proto_item_set_generated(proto_tree_add_ipv4(t, hf_stltp_inner_dst, tvb, 0, 0, g_htonl(it->u.inner.dst)));
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_srcport, tvb, 0, 0, it->u.inner.srcport));
    ti = proto_tree_add_uint(t, hf_stltp_inner_dstport, tvb, 0, 0, it->u.inner.dstport);
    proto_item_append_text(ti, " (%s)", inner_port_name(it->u.inner.dstport));
    proto_item_set_generated(ti);
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_payload_type, tvb, 0, 0, it->u.inner.pt));
    proto_item_set_generated(proto_tree_add_boolean(t, hf_stltp_inner_marker, tvb, 0, 0, it->u.inner.marker));
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_seq, tvb, 0, 0, it->u.inner.seq));
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_timestamp, tvb, 0, 0, it->u.inner.timestamp));
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_ssrc, tvb, 0, 0, it->u.inner.ssrc));
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_inner_payload_length, tvb, 0, 0, it->u.inner.payload_len));
}

static void
show_unit(proto_tree *tree, tvbuff_t *tvb, packet_info *pinfo, const stltp_item_t *it)
{
    proto_item *ti;
    proto_tree *t;
    uint16_t port = it->u.unit.port;
    bool is_bbp = it->u.unit.pt == ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_BASEBAND_PACKET;

    if (is_bbp) {
        ti = proto_tree_add_none_format(tree, hf_stltp_unit, tvb, 0, 0,
                "Baseband packet: PLP %u, %u bytes, %u ALP packet(s) completed",
                port - STLTP_INNER_PORT_BBP_BASE, it->u.unit.length, it->u.unit.alp_count);
    } else {
        ti = proto_tree_add_none_format(tree, hf_stltp_unit, tvb, 0, 0,
                "%s: %u bytes", val_to_str_const(it->u.unit.pt,
                    atsc3_stltp_ctp_inner_payload_type_mapping, "Data unit"),
                it->u.unit.length);
    }
    proto_item_set_generated(ti);
    t = proto_item_add_subtree(ti, ett_stltp_unit);
    proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_unit_length, tvb, 0, 0, it->u.unit.length));

    if (is_bbp) {
        proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_plp, tvb, 0, 0, port - STLTP_INNER_PORT_BBP_BASE));
        proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_bbp_mode, tvb, 0, 0, it->u.unit.mode));
        ti = proto_tree_add_uint(t, hf_stltp_bbp_pointer, tvb, 0, 0, it->u.unit.pointer);
        if (it->u.unit.pointer == STLTP_BBP_POINTER_NONE)
            proto_item_append_text(ti, " (no ALP packet starts in this baseband packet)");
        proto_item_set_generated(ti);
        if (it->u.unit.mode) {
            proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_bbp_ofi, tvb, 0, 0, it->u.unit.ofi));
            if (it->u.unit.ofi) {
                proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_bbp_ext_type, tvb, 0, 0, it->u.unit.ext_type));
                proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_bbp_ext_length, tvb, 0, 0, it->u.unit.ext_len));
            }
        }
        proto_item_set_generated(proto_tree_add_uint(t, hf_stltp_bbp_alp_count, tvb, 0, 0, it->u.unit.alp_count));
    } else if (it->u.unit.data) {
        tvbuff_t *utvb = tvb_new_child_real_data(tvb, it->u.unit.data, it->u.unit.length, it->u.unit.length);
        add_new_data_source(pinfo, utvb, val_to_str_const(it->u.unit.pt,
                atsc3_stltp_ctp_inner_payload_type_mapping, "STLTP data unit"));
        proto_tree_add_item(t, hf_stltp_unit_data, utvb, 0, -1, ENC_NA);
    }
}

/* ------------------------------------------------------------------------
 * Dissector
 */
static int
dissect_atsc3_stltp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
    unsigned len = tvb_captured_length(tvb);
    if (len < STLTP_RTP_HDR_LEN)
        return 0;

    uint8_t b0 = tvb_get_uint8(tvb, 0);
    uint8_t b1 = tvb_get_uint8(tvb, 1);
    bool padding = (b0 & 0x20) != 0;
    bool extension = (b0 & 0x10) != 0;
    unsigned csrc_count = b0 & 0x0F;
    bool marker = (b1 & 0x80) != 0;
    uint8_t pt = b1 & 0x7F;
    uint16_t seq = tvb_get_ntohs(tvb, 2);
    unsigned packet_offset = tvb_get_ntohs(tvb, 10);

    col_set_str(pinfo->cinfo, COL_PROTOCOL, "STLTP");
    col_add_fstr(pinfo->cinfo, COL_INFO, "%s Seq=%u%s",
            val_to_str_const(pt, atsc3_stltp_ctp_outer_payload_type_mapping, "Tunnel"),
            seq, marker ? " Marker" : "");

    proto_item *ti = proto_tree_add_item(tree, proto_atsc3_stltp, tvb, 0, -1, ENC_NA);
    proto_tree *stltp_tree = proto_item_add_subtree(ti, ett_stltp);
    proto_tree *outer = proto_tree_add_subtree(stltp_tree, tvb, 0, STLTP_RTP_HDR_LEN,
            ett_stltp_outer, NULL, "Tunnel header");

    proto_tree_add_item(outer, hf_stltp_version, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_padding, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_extension, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_csrc_count, tvb, 0, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_marker, tvb, 1, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_payload_type, tvb, 1, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_seq, tvb, 2, 2, ENC_BIG_ENDIAN);
    if (pt == ATSC3_STLTP_CTP_OUTER_PAYLOAD_TYPE_STLTP) {
        proto_tree_add_item(outer, hf_stltp_timestamp, tvb, 4, 4, ENC_BIG_ENDIAN);
    } else {
        proto_tree_add_item(outer, hf_stltp_timestamp_min_seconds, tvb, 4, 2, ENC_BIG_ENDIAN);
        proto_tree_add_item(outer, hf_stltp_timestamp_min_fraction, tvb, 6, 2, ENC_BIG_ENDIAN);
    }
    proto_tree_add_item(outer, hf_stltp_protocol_version, tvb, 8, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_redundancy, tvb, 8, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_number_of_channels, tvb, 8, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_reserved, tvb, 8, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(outer, hf_stltp_packet_offset, tvb, 10, 2, ENC_BIG_ENDIAN);

    unsigned hl = STLTP_RTP_HDR_LEN + csrc_count * 4;
    if (extension && len >= hl + 4)
        hl += 4 + tvb_get_ntohs(tvb, hl + 2) * 4u;
    unsigned payload_len = len > hl ? len - hl : 0;
    if (padding && payload_len > 0) {
        uint8_t pad = tvb_get_uint8(tvb, len - 1);
        if (pad <= payload_len)
            payload_len -= pad;
    }
    if (payload_len > 0)
        proto_tree_add_item(stltp_tree, hf_stltp_payload, tvb, hl, payload_len, ENC_NA);

    if (pt != ATSC3_STLTP_CTP_OUTER_PAYLOAD_TYPE_STLTP)
        return len;     /* DSTP / ALPTP tunnels: header only */

    /* First pass: run the reassembly state machine and save the results */
    stltp_frame_t *frame = (stltp_frame_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_atsc3_stltp, 0);
    if (!frame && !PINFO_FD_VISITED(pinfo)) {
        conversation_t *conv = find_or_create_conversation(pinfo);
        stltp_tunnel_t *tunnel = (stltp_tunnel_t *)conversation_get_proto_data(conv, proto_atsc3_stltp);
        if (!tunnel) {
            tunnel = wmem_new0(wmem_file_scope(), stltp_tunnel_t);
            tunnel->streams = wmem_map_new(wmem_file_scope(), g_int64_hash, g_int64_equal);
            conversation_add_proto_data(conv, proto_atsc3_stltp, tunnel);
        }
        frame = wmem_new0(wmem_file_scope(), stltp_frame_t);
        p_add_proto_data(wmem_file_scope(), pinfo, proto_atsc3_stltp, 0, frame);

        stltp_ctx_t ctx = { tunnel, frame, 0 };
        const uint8_t *payload = tvb_get_ptr(tvb, hl, payload_len);
        tunnel_process(&ctx, seq, marker, packet_offset, payload, payload_len);
    }
    if (!frame || !frame->items)
        return len;

    /* Show what completed in this frame */
    unsigned n = wmem_array_get_count(frame->items);
    unsigned alp_index = 0;
    bool first_alp = true;

    /* Keep the packet list showing the tunnel endpoints */
    address save_src, save_dst, save_net_src, save_net_dst;
    copy_address_shallow(&save_src, &pinfo->src);
    copy_address_shallow(&save_dst, &pinfo->dst);
    copy_address_shallow(&save_net_src, &pinfo->net_src);
    copy_address_shallow(&save_net_dst, &pinfo->net_dst);
    uint32_t save_srcport = pinfo->srcport, save_destport = pinfo->destport;
    port_type save_ptype = pinfo->ptype;

    for (unsigned i = 0; i < n; i++) {
        stltp_item_t *it = (stltp_item_t *)wmem_array_index(frame->items, i);
        switch (it->type) {
        case STLTP_ITEM_INNER:
            show_inner(stltp_tree, tvb, it);
            break;
        case STLTP_ITEM_UNIT:
            show_unit(stltp_tree, tvb, pinfo, it);
            break;
        case STLTP_ITEM_EVENT:
            show_event(pinfo, ti, it);
            break;
        case STLTP_ITEM_ALP:
        {
            if (!alp_handle)
                break;
            if (alp_index >= STLTP_MAX_ALP_PER_FRAME) {
                if (alp_index++ == STLTP_MAX_ALP_PER_FRAME)
                    expert_add_info(pinfo, ti, &ei_stltp_alp_too_many);
                break;
            }
            tvbuff_t *alp_tvb = tvb_new_child_real_data(tvb, it->u.alp.data,
                    it->u.alp.length, it->u.alp.length);
            char *name = wmem_strdup_printf(pinfo->pool, "ALP #%u (PLP %u)", ++alp_index, it->u.alp.plp);
            add_new_data_source(pinfo, alp_tvb, name);
            /* Each ALP packet's protocols append to the Info column */
            col_append_str(pinfo->cinfo, COL_INFO, first_alp ? " | " : " ; ");
            col_set_fence(pinfo->cinfo, COL_INFO);
            first_alp = false;
            call_dissector(alp_handle, alp_tvb, pinfo, tree);
            break;
        }
        }
    }

    copy_address_shallow(&pinfo->src, &save_src);
    copy_address_shallow(&pinfo->dst, &save_dst);
    copy_address_shallow(&pinfo->net_src, &save_net_src);
    copy_address_shallow(&pinfo->net_dst, &save_net_dst);
    pinfo->srcport = save_srcport;
    pinfo->destport = save_destport;
    pinfo->ptype = save_ptype;

    return len;
}

/*
 * Heuristic: an STLTP tunnel packet with the marker bit set, whose
 * packet_offset points at an inner IPv4/UDP/RTP packet sent to one of the
 * A/324 inner stream ports with an STLTP inner payload type.
 */
static bool
dissect_atsc3_stltp_heur(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
    unsigned len = tvb_captured_length(tvb);
    if (len < STLTP_RTP_HDR_LEN + 20 + 8 + STLTP_RTP_HDR_LEN)
        return false;
    uint8_t b0 = tvb_get_uint8(tvb, 0);
    uint8_t b1 = tvb_get_uint8(tvb, 1);
    if ((b0 & 0xDF) != 0x80)                     /* v2, no extension, no CSRC */
        return false;
    if (b1 != (0x80 | ATSC3_STLTP_CTP_OUTER_PAYLOAD_TYPE_STLTP))   /* marker + PT 97 */
        return false;
    unsigned off = STLTP_RTP_HDR_LEN + tvb_get_ntohs(tvb, 10);
    if (off + 20 + 8 + STLTP_RTP_HDR_LEN > len)
        return false;
    if (tvb_get_uint8(tvb, off) != 0x45 || tvb_get_uint8(tvb, off + 9) != 17)
        return false;
    unsigned ip_total = tvb_get_ntohs(tvb, off + 2);
    if (ip_total < 20 + 8 + STLTP_RTP_HDR_LEN)
        return false;
    uint16_t dport = tvb_get_ntohs(tvb, off + 22);
    if (dport < STLTP_INNER_PORT_BBP_BASE || dport > STLTP_INNER_PORT_MAX)
        return false;
    uint8_t rtp0 = tvb_get_uint8(tvb, off + 28);
    uint8_t ipt = tvb_get_uint8(tvb, off + 29) & 0x7F;
    if ((rtp0 & 0xC0) != 0x80)
        return false;
    if (ipt < ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_TIMING_AND_MANAGEMENT ||
        ipt > ATSC3_STLTP_CTP_INNER_PAYLOAD_TYPE_SECURITY_DATA_STREAM_SIGNING_ENTITY_PUBLIC_KEYS)
        return false;

    conversation_set_dissector(find_or_create_conversation(pinfo), stltp_handle);
    dissect_atsc3_stltp(tvb, pinfo, tree, data);
    return true;
}

void
proto_register_atsc3_stltp(void)
{
    static hf_register_info hf[] = {
        { &hf_stltp_version, { "Version", "atsc3-stltp.version",
            FT_UINT8, BASE_DEC, NULL, 0xC0, NULL, HFILL } },
        { &hf_stltp_padding, { "Padding", "atsc3-stltp.padding",
            FT_BOOLEAN, 8, NULL, 0x20, NULL, HFILL } },
        { &hf_stltp_extension, { "Extension", "atsc3-stltp.extension",
            FT_BOOLEAN, 8, NULL, 0x10, NULL, HFILL } },
        { &hf_stltp_csrc_count, { "CSRC count", "atsc3-stltp.csrc_count",
            FT_UINT8, BASE_DEC, NULL, 0x0F, NULL, HFILL } },
        { &hf_stltp_marker, { "Marker", "atsc3-stltp.marker",
            FT_BOOLEAN, 8, NULL, 0x80, "An inner packet starts in this payload, at the packet offset", HFILL } },
        { &hf_stltp_payload_type, { "Payload type", "atsc3-stltp.payload_type",
            FT_UINT8, BASE_DEC, VALS(atsc3_stltp_ctp_outer_payload_type_mapping), 0x7F, NULL, HFILL } },
        { &hf_stltp_seq, { "Sequence number", "atsc3-stltp.seq",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_timestamp, { "Timestamp", "atsc3-stltp.timestamp",
            FT_UINT32, BASE_HEX, NULL, 0, NULL, HFILL } },
        { &hf_stltp_timestamp_min_seconds, { "Timestamp (minimal) seconds", "atsc3-stltp.timestamp_min.seconds",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_timestamp_min_fraction, { "Timestamp (minimal) fraction", "atsc3-stltp.timestamp_min.fraction",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_protocol_version, { "Protocol version", "atsc3-stltp.protocol_version",
            FT_UINT16, BASE_DEC, NULL, 0xC000, NULL, HFILL } },
        { &hf_stltp_redundancy, { "Redundancy", "atsc3-stltp.redundancy",
            FT_UINT16, BASE_DEC, NULL, 0x3000, NULL, HFILL } },
        { &hf_stltp_number_of_channels, { "Number of channels", "atsc3-stltp.number_of_channels",
            FT_UINT16, BASE_DEC, NULL, 0x0C00, NULL, HFILL } },
        { &hf_stltp_reserved, { "Reserved", "atsc3-stltp.reserved",
            FT_UINT16, BASE_HEX, NULL, 0x03FF, NULL, HFILL } },
        { &hf_stltp_packet_offset, { "Packet offset", "atsc3-stltp.packet_offset",
            FT_UINT16, BASE_DEC, NULL, 0, "Offset in the payload of the first inner packet that starts here", HFILL } },
        { &hf_stltp_payload, { "Tunnel payload", "atsc3-stltp.payload",
            FT_BYTES, BASE_NONE, NULL, 0, NULL, HFILL } },

        { &hf_stltp_inner, { "Inner packet", "atsc3-stltp.inner",
            FT_NONE, BASE_NONE, NULL, 0, "An inner packet completed in this frame", HFILL } },
        { &hf_stltp_inner_src, { "Source address", "atsc3-stltp.inner.src",
            FT_IPv4, BASE_NONE, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_dst, { "Destination address", "atsc3-stltp.inner.dst",
            FT_IPv4, BASE_NONE, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_srcport, { "Source port", "atsc3-stltp.inner.srcport",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_dstport, { "Destination port", "atsc3-stltp.inner.dstport",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_payload_type, { "Payload type", "atsc3-stltp.inner.payload_type",
            FT_UINT8, BASE_DEC, VALS(atsc3_stltp_ctp_inner_payload_type_mapping), 0, NULL, HFILL } },
        { &hf_stltp_inner_marker, { "Marker", "atsc3-stltp.inner.marker",
            FT_BOOLEAN, BASE_NONE, NULL, 0, "A data unit starts in this inner packet", HFILL } },
        { &hf_stltp_inner_seq, { "Sequence number", "atsc3-stltp.inner.seq",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_timestamp, { "Timestamp", "atsc3-stltp.inner.timestamp",
            FT_UINT32, BASE_HEX, NULL, 0, NULL, HFILL } },
        { &hf_stltp_inner_ssrc, { "SSRC / unit length", "atsc3-stltp.inner.ssrc",
            FT_UINT32, BASE_DEC, NULL, 0, "Baseband packet length when the marker is set", HFILL } },
        { &hf_stltp_inner_payload_length, { "Payload length", "atsc3-stltp.inner.payload_length",
            FT_UINT32, BASE_DEC, NULL, 0, NULL, HFILL } },

        { &hf_stltp_unit, { "Data unit", "atsc3-stltp.unit",
            FT_NONE, BASE_NONE, NULL, 0, "A baseband packet, preamble or T&M packet completed in this frame", HFILL } },
        { &hf_stltp_unit_length, { "Length", "atsc3-stltp.unit.length",
            FT_UINT32, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_plp, { "PLP", "atsc3-stltp.plp",
            FT_UINT8, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_bbp_mode, { "Mode", "atsc3-stltp.bbp.mode",
            FT_UINT8, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_bbp_pointer, { "Pointer", "atsc3-stltp.bbp.pointer",
            FT_UINT16, BASE_DEC, NULL, 0, "Offset of the first ALP packet that starts in the payload", HFILL } },
        { &hf_stltp_bbp_ofi, { "Optional field indicator", "atsc3-stltp.bbp.ofi",
            FT_UINT8, BASE_DEC, VALS(stltp_bbp_ofi_vals), 0, NULL, HFILL } },
        { &hf_stltp_bbp_ext_type, { "Extension type", "atsc3-stltp.bbp.ext_type",
            FT_UINT8, BASE_DEC, VALS(stltp_bbp_ext_type_vals), 0, NULL, HFILL } },
        { &hf_stltp_bbp_ext_length, { "Extension length", "atsc3-stltp.bbp.ext_length",
            FT_UINT16, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_bbp_alp_count, { "ALP packets completed", "atsc3-stltp.bbp.alp_count",
            FT_UINT32, BASE_DEC, NULL, 0, NULL, HFILL } },
        { &hf_stltp_unit_data, { "Data", "atsc3-stltp.unit.data",
            FT_BYTES, BASE_NONE, NULL, 0, NULL, HFILL } },
    };

    static int *ett[] = {
        &ett_stltp,
        &ett_stltp_outer,
        &ett_stltp_inner,
        &ett_stltp_unit,
    };

    static ei_register_info ei[] = {
        { &ei_stltp_outer_seq_gap, { "atsc3-stltp.seq_gap", PI_SEQUENCE, PI_WARN,
            "Tunnel sequence gap", EXPFILL } },
        { &ei_stltp_outer_unsynced, { "atsc3-stltp.unsynced", PI_SEQUENCE, PI_NOTE,
            "Waiting for a tunnel packet with the marker set to synchronize", EXPFILL } },
        { &ei_stltp_outer_bad_offset, { "atsc3-stltp.bad_offset", PI_MALFORMED, PI_ERROR,
            "Packet offset beyond the payload", EXPFILL } },
        { &ei_stltp_inner_lost_sync, { "atsc3-stltp.inner.lost_sync", PI_SEQUENCE, PI_WARN,
            "Inner packet stream lost sync", EXPFILL } },
        { &ei_stltp_inner_malformed, { "atsc3-stltp.inner.malformed", PI_MALFORMED, PI_ERROR,
            "Malformed inner packet", EXPFILL } },
        { &ei_stltp_inner_seq_gap, { "atsc3-stltp.inner.seq_gap", PI_SEQUENCE, PI_WARN,
            "Inner stream sequence gap", EXPFILL } },
        { &ei_stltp_unit_length, { "atsc3-stltp.unit.bad_length", PI_MALFORMED, PI_WARN,
            "Data unit length mismatch", EXPFILL } },
        { &ei_stltp_bbp_malformed, { "atsc3-stltp.bbp.malformed", PI_MALFORMED, PI_ERROR,
            "Malformed baseband packet", EXPFILL } },
        { &ei_stltp_alp_lost_sync, { "atsc3-stltp.alp.lost_sync", PI_SEQUENCE, PI_WARN,
            "ALP stream lost sync", EXPFILL } },
        { &ei_stltp_alp_too_many, { "atsc3-stltp.alp.too_many", PI_MALFORMED, PI_WARN,
            "Too many ALP packets completed in this frame; only the first " G_STRINGIFY(STLTP_MAX_ALP_PER_FRAME) " were dissected", EXPFILL } },
    };

    proto_atsc3_stltp = proto_register_protocol("ATSC 3.0 STLTP", "ATSC3 STLTP", "atsc3-stltp");
    proto_register_field_array(proto_atsc3_stltp, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    expert_module_t *expert = expert_register_protocol(proto_atsc3_stltp);
    expert_register_field_array(expert, ei, array_length(ei));

    stltp_handle = register_dissector("atsc3-stltp", dissect_atsc3_stltp, proto_atsc3_stltp);

    module_t *module = prefs_register_protocol(proto_atsc3_stltp, NULL);
    prefs_register_bool_preference(module, "reassemble",
            "Reassemble baseband packets and dissect their ALP packets",
            "Reassemble the inner packets, baseband packets and ALP packets carried in the "
            "tunnel, and dissect the ALP packets (LLS, ROUTE, MMTP, ...). Uses memory in "
            "proportion to the data carried.",
            &stltp_pref_reassemble);
}

void
proto_reg_handoff_atsc3_stltp(void)
{
    dissector_add_for_decode_as_with_preference("udp.port", stltp_handle);
    heur_dissector_add("udp", dissect_atsc3_stltp_heur, "ATSC 3.0 STLTP over UDP",
            "atsc3_stltp_udp", proto_atsc3_stltp, HEURISTIC_ENABLE);
    alp_handle = find_dissector_add_dependency("alp", proto_atsc3_stltp);
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
