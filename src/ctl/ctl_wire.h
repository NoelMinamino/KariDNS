#ifndef CTL_WIRE_H
#define CTL_WIRE_H

/*
 * ctl_wire.h - KDCTL/1, the KariDNS control channel protocol: constants, byte layouts, encoders and bounds-checked parsers.
 *
 * The specification is docs/kdctl1-spec.md; a section number in a comment of src/ctl/ means that document.  src/ctl/ is a pure library
 * (no socket, no file, no clock: datagrams, times and storage come in as arguments and callbacks).  It includes src/lib/ and OpenSSL
 * only (tests/check_layer_includes.pl).
 *
 * Every integer on the wire is unsigned and big-endian, and no C struct is ever sent (3.2).  A parser never reads past `len`, never
 * trusts a length it has not compared, and refuses a reserved byte that is not zero.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* --- return values of src/ctl/ ------------------------------------------------------------------------------------------------- */
#define CTL_OK 0
#define CTL_ERR (-1)              /* malformed input, failed check, failed call */
#define CTL_ERR_NO_PQ (-2)        /* this libcrypto has no ML-KEM-1024 / ML-DSA-87 (OpenSSL before 3.5) */
#define CTL_ERR_BUSY (-3)
#define CTL_ERR_IO (-4)           /* a storage callback failed */
#define CTL_ERR_NOT_FOUND (-5)
#define CTL_ERR_LIMIT (-6)
#define CTL_ERR_AGAIN (-7)        /* the storage of a bulk object has to be asked again later (ctl_bulk.h) */

/* --- times: microseconds.  mono never goes back, wall is UTC since 1970 --------------------------------------------------------- */
typedef struct {
    uint64_t mono;
    uint64_t wall;
} ctl_now_t;
#define CTL_SEC 1000000ULL
#define CTL_MSEC 1000ULL

/* --- constants (Appendix A) ----------------------------------------------------------------------------------------------------- */
#define CTL_VERSION 0x01
#define CTL_SUITE 0x01
#define CTL_DGRAM_MAX 1200                       /* sent, and the exact length of every fragment of HS1 / EN1 */
#define CTL_DGRAM_RX_MAX 1452                    /* accepted (DATA) */
#define CTL_FRAG_HDR 48
#define CTL_FRAG_PAYLOAD 1136
#define CTL_TAG_LEN 16
#define CTL_FRAG_MAX 8                           /* the largest frag_count (EN1, EN2) */
#ifndef CTL_CLOCK_WINDOW                         /* (a test build may shorten it: tests/run_ctrl_silence_test.sh) */
#define CTL_CLOCK_WINDOW (120 * CTL_SEC)         /* W */
#endif
#define CTL_RECOVERY_WAIT (2 * CTL_CLOCK_WINDOW + 10 * CTL_SEC)
#define CTL_CLOCK_STEP (5 * CTL_SEC)
#define CTL_UNCONFIRMED_TTL (10 * CTL_SEC)
#define CTL_IDLE_TTL (120 * CTL_SEC)
#define CTL_MAX_AGE (3600 * CTL_SEC)
#define CTL_REKEY_AGE (3000 * CTL_SEC)
#define CTL_REKEY_PACKETS 7000000ULL
#define CTL_MAX_PACKETS 8388608ULL               /* 2^23 */
#define CTL_MAX_AUTH_FAIL (1ULL << 36)
#define CTL_PEERS 256
#define CTL_LOCATORS_PER_PEER 2
#define CTL_LOCATORS (CTL_PEERS * CTL_LOCATORS_PER_PEER)
#define CTL_PEER_ENROLL CTL_PEERS                /* the pseudo peer index of the enrollment window */

/* --- sizes of the primitives (3.1) ---------------------------------------------------------------------------------------------- */
#define CTL_HASH_LEN 48
#define CTL_LOCATOR_LEN 16
#define CTL_HSID_LEN 16
#define CTL_EK_LEN 1568
#define CTL_CT_LEN 1568
#define CTL_KPQ_LEN 32
#define CTL_X_LEN 97                             /* P-384, uncompressed */
#define CTL_KEC_LEN 48
#define CTL_PK_LEN 2592
#define CTL_SIG_LEN 4627
#define CTL_SIGSEED_LEN 32
#define CTL_AEAD_TAG 16
#define CTL_KEY_LEN 32
#define CTL_IV_LEN 12
#define CTL_PARAMS_LEN 32
#define CTL_NAME_LEN 64                          /* the field; a name is 1 to 63 bytes */

/* --- datagram types (5) and bodies ---------------------------------------------------------------------------------------------- */
enum { CTL_HS1 = 1, CTL_HS2 = 2, CTL_DATA = 3, CTL_EN1 = 4, CTL_EN2 = 5 };

#define CTL_HS1_LEN 6816
#define CTL_HS2_LEN 6340
#define CTL_EN1_LEN 9088
#define CTL_EN2_LEN 9012
#define CTL_BODY_MAX 9088

/* every body starts with the ML-KEM part (ek_I or ct) and the P-384 share */
#define CTL_OFF_X 1568
#define CTL_OFF_REST 1665                        /* params_I (HS1), sealed_R, sealed_E1, sealed_E2 */
#define CTL_HS1_OFF_SIG 1697
#define CTL_HS1_OFF_PAD 6324
#define CTL_HS2_SEALED_LEN 4675
#define CTL_EN1_SEALED_LEN 7331
#define CTL_EN1_OFF_PAD 8996
#define CTL_EN2_SEALED_LEN 7347
/* the plaintext of sealed_E1: params_I 32, pk_I 2592, name_I 64, sig_I; of sealed_E2: params_R 32, locator 16, pk_R 2592, name_R 64, sig_R */
#define CTL_E1_PLAIN_LEN (CTL_EN1_SEALED_LEN - CTL_AEAD_TAG)
#define CTL_E1_OFF_PK 32
#define CTL_E1_OFF_NAME 2624
#define CTL_E1_OFF_SIG 2688
#define CTL_E2_PLAIN_LEN (CTL_EN2_SEALED_LEN - CTL_AEAD_TAG)
#define CTL_E2_OFF_LOC 32
#define CTL_E2_OFF_PK 48
#define CTL_E2_OFF_NAME 2640
#define CTL_E2_OFF_SIG 2704

/* --- integers ------------------------------------------------------------------------------------------------------------------- */
static inline void ctl_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void ctl_put32(uint8_t *p, uint32_t v) { ctl_put16(p, (uint16_t)(v >> 16)); ctl_put16(p + 2, (uint16_t)v); }
static inline void ctl_put64(uint8_t *p, uint64_t v) { ctl_put32(p, (uint32_t)(v >> 32)); ctl_put32(p + 4, (uint32_t)v); }
static inline uint16_t ctl_get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t ctl_get32(const uint8_t *p) { return ((uint32_t)ctl_get16(p) << 16) | ctl_get16(p + 2); }
static inline uint64_t ctl_get64(const uint8_t *p) { return ((uint64_t)ctl_get32(p) << 32) | ctl_get32(p + 4); }
bool ctl_is_zero(const uint8_t *p, size_t n);

/* --- addresses: the 5-tuple comes from the caller --------------------------------------------------------------------------------- */
typedef struct {
    uint8_t family;                              /* 4 or 6 */
    uint8_t addr[16];                            /* IPv4: the first 4 bytes, the rest zero */
    uint16_t port;
} ctl_addr_t;
bool ctl_addr_eq(const ctl_addr_t *a, const ctl_addr_t *b);                    /* address and port */
bool ctl_addr_same_source(const ctl_addr_t *a, const ctl_addr_t *b);           /* the same IPv4 address or IPv6 /64 (8.2) */

/* --- handshake datagram (5.1) ------------------------------------------------------------------------------------------------------ */
typedef struct {
    uint8_t type, index, count;
    uint16_t msg_len;
    uint64_t timestamp;
    const uint8_t *locator, *hs_id;              /* 16 each, into the datagram */
    const uint8_t *data;                         /* the fragment */
    size_t data_len;
    const uint8_t *tag;                          /* over the bytes before it */
    size_t signed_len;                           /* 48 + data_len */
} ctl_frag_t;

/* msg_len / frag_count of a handshake type; 0 for any other type */
size_t ctl_body_len(uint8_t type);
unsigned ctl_frag_count(uint8_t type);
/* the length of the UDP payload of fragment `index` */
size_t ctl_frag_dgram_len(uint8_t type, unsigned index);

/* S1 of 7.2: the length and every constant of the header.  The tag is not checked here. */
int ctl_frag_parse(const uint8_t *d, size_t len, ctl_frag_t *f);
/* header and fragment `index` of body; returns the length without the tag, which the caller appends (ctl_keys.h) */
size_t ctl_frag_put(uint8_t *out, uint8_t type, unsigned index, uint64_t ts, const uint8_t *locator, const uint8_t *hs_id, const uint8_t *body);
/* HDR(m) of 6.1 */
#define CTL_HDR_LEN 46
void ctl_hdr(uint8_t out[CTL_HDR_LEN], uint8_t type, uint64_t ts, const uint8_t *locator, const uint8_t *hs_id);

/* a name of 1 to 63 bytes of [A-Za-z0-9._-] (4) and its zero-padded field (5.4) */
bool ctl_name_ok(const char *name);
int ctl_name_put(uint8_t out[CTL_NAME_LEN], const char *name);
int ctl_name_get(const uint8_t in[CTL_NAME_LEN], char out[CTL_NAME_LEN]);
/* a domain name in wire form that fills all n octets, without an upper case letter */
bool ctl_zone_name_ok(const uint8_t *p, size_t n);

/* --- params (5.6) ----------------------------------------------------------------------------------------------------------------- */
typedef struct {
    uint32_t receiver_index;
    uint32_t max_rpc, max_rpc_stream, max_bulk, max_bulk_stream;       /* KiB */
    uint16_t max_rpc_streams, max_bulk_streams;
} ctl_params_t;
#define CTL_RPC_WIN_R 64                         /* KiB: RPC credit at the responder = the largest request */
#define CTL_RPC_WIN_I 1024                       /* KiB: at the initiator = the largest response */
#define CTL_BULK_WIN0 8                          /* KiB per session at the start */
#define CTL_BULK_STREAM_WIN0 4
#define CTL_MAX_RPC_STREAMS 16
#define CTL_MAX_BULK_STREAMS 2
void ctl_params_default(ctl_params_t *p, bool responder, uint32_t receiver_index);
void ctl_params_put(uint8_t out[CTL_PARAMS_LEN], const ctl_params_t *p);
/* parses and applies the validity rules of 5.6 for the sender's role */
int ctl_params_get(const uint8_t in[CTL_PARAMS_LEN], bool from_responder, ctl_params_t *p);

/* --- DATA datagram (5.5) ------------------------------------------------------------------------------------------------------------ */
#define CTL_DATA_HDR 16
#define CTL_DATA_OVERHEAD 32
#define CTL_DATA_PLAIN_MAX (CTL_DGRAM_MAX - CTL_DATA_OVERHEAD)          /* 1,168 */
#define CTL_DATA_PLAIN_RX_MAX (CTL_DGRAM_RX_MAX - CTL_DATA_OVERHEAD)
void ctl_data_hdr_put(uint8_t out[CTL_DATA_HDR], uint32_t receiver_index, uint64_t pn);
int ctl_data_hdr_get(const uint8_t *d, size_t len, uint32_t *receiver_index, uint64_t *pn);

/* --- frames (11.1) ------------------------------------------------------------------------------------------------------------------- */
enum {
    CTL_F_PADDING = 0x00, CTL_F_PING = 0x01, CTL_F_ACK = 0x02, CTL_F_CLOSE = 0x03, CTL_F_STREAM = 0x10, CTL_F_MAX_DATA = 0x11,
    CTL_F_MAX_STREAM_DATA = 0x12, CTL_F_RESET_STREAM = 0x13, CTL_F_STOP_STREAM = 0x14
};
#define CTL_FRAME_HDR 4
#define CTL_STREAM_FIN 0x01
#define CTL_STREAM_DATA_MAX (CTL_DATA_PLAIN_MAX - CTL_FRAME_HDR - 12)   /* 1,152 */
#define CTL_ACK_RANGES 31
#define CTL_CLOSE_TEXT 128

/* codes of CLOSE (11.7) */
enum { CTL_CLOSE_DONE = 0, CTL_CLOSE_FRAME_ERROR = 1, CTL_CLOSE_FLOW_ERROR = 2, CTL_CLOSE_LIMIT = 3, CTL_CLOSE_INTERNAL = 4, CTL_CLOSE_SHUTDOWN = 5 };

/* An ACK lists the received packet numbers downwards from `largest`: first_len of them, then n times `gap` numbers that are missing and
 * `len` that are there.  first_len, gap and len are at least 1, and no range goes below 0. */
typedef struct {
    uint64_t largest;
    uint32_t delay_us, first_len;
    uint8_t n;
    struct { uint32_t gap, len; } r[CTL_ACK_RANGES];
} ctl_ack_t;

typedef struct {
    uint8_t type, flags;
    union {
        ctl_ack_t ack;
        struct { uint16_t code; const uint8_t *text; size_t text_len; } close;
        struct { uint32_t id; uint64_t off; const uint8_t *data; size_t len; bool fin; } stream;
        struct { uint8_t cls; uint64_t limit; } max_data;
        struct { uint32_t id; uint64_t limit; } max_stream;
        struct { uint32_t id; uint16_t code; uint64_t final_size; } reset;
        struct { uint32_t id; uint16_t code; } stop;
    } u;
} ctl_frame_t;

/* the next frame of a packet at *off: 1 a frame, 0 the end, CTL_ERR a frame that is not valid (the session ends with FRAME_ERROR) */
int ctl_frame_next(const uint8_t *p, size_t len, size_t *off, ctl_frame_t *f);
static inline bool ctl_frame_eliciting(uint8_t type) { return type == CTL_F_PING || type >= CTL_F_STREAM; }

/* writers: the bytes written, 0 when they do not fit into cap */
size_t ctl_put_ping(uint8_t *p, size_t cap);
size_t ctl_put_padding(uint8_t *p, size_t cap, size_t zeros);
size_t ctl_put_ack(uint8_t *p, size_t cap, const ctl_ack_t *a);          /* as many ranges as fit */
size_t ctl_put_close(uint8_t *p, size_t cap, uint16_t code, const char *text);
size_t ctl_put_stream_hdr(uint8_t *p, size_t cap, uint32_t id, uint64_t off, size_t len, bool fin);    /* the data follows: 16 bytes + len */
size_t ctl_put_max_data(uint8_t *p, size_t cap, uint8_t cls, uint64_t limit);
size_t ctl_put_max_stream(uint8_t *p, size_t cap, uint32_t id, uint64_t limit);
size_t ctl_put_reset(uint8_t *p, size_t cap, uint32_t id, uint16_t code, uint64_t final_size);
size_t ctl_put_stop(uint8_t *p, size_t cap, uint32_t id, uint16_t code);

/* --- RPC envelope and TLVs (12.2) ----------------------------------------------------------------------------------------------------- */
#define CTL_ENV_LEN 40
#define CTL_RPC_VERSION 1
#define CTL_RPC_REQUEST 1
#define CTL_RPC_RESPONSE 2
#define CTL_RPC_MORE 0x0001
#define CTL_RPC_REQ_MAX 65536                    /* envelope included */
#define CTL_RPC_RESP_MAX 1048576
#define CTL_RPC_TLVS 4096
#define CTL_DEADLINE_MIN 1000
#define CTL_DEADLINE_MAX 600000
#define CTL_REQID_LEN 16

typedef struct {
    uint8_t kind;
    uint16_t op, status, flags;
    uint32_t body_len, deadline_ms;
    uint8_t request_id[CTL_REQID_LEN];
} ctl_env_t;
void ctl_env_put(uint8_t out[CTL_ENV_LEN], const ctl_env_t *e);
/* the first 40 bytes of a message; body_len is checked against the limit of its kind */
int ctl_env_get(const uint8_t in[CTL_ENV_LEN], ctl_env_t *e);

enum {
    CTL_T_ZONE = 0x8001, CTL_T_VIEW = 0x8002, CTL_T_OPTIONS = 0x8003, CTL_T_IF_SERIAL = 0x8004, CTL_T_IF_INSTANCE = 0x8005,
    CTL_T_CURSOR = 0x8006, CTL_T_PATTERN = 0x8007, CTL_T_LIMIT = 0x8008, CTL_T_QUERY_REQUEST_ID = 0x8010, CTL_T_INSTANCE_ID = 0x8011,
    CTL_T_NEW_PUBKEY = 0x8012, CTL_T_NEW_LOCATOR = 0x8013, CTL_T_SIG_OLD = 0x8014, CTL_T_SIG_NEW = 0x8015,
    CTL_T_FEED = 0x8020, CTL_T_MANIFEST = 0x8021, CTL_T_WAIT = 0x8022, CTL_T_ZONES = 0x8023, CTL_T_BATCH = 0x8024, CTL_T_BUCKETS = 0x8025, CTL_T_ENTRIES = 0x8026,
    CTL_T_AGE = 0x8027, CTL_T_TIMES = 0x8028, CTL_T_LEFT = 0x8029,
    CTL_T_TEXT = 0x0010, CTL_T_DETAIL_CODE = 0x0011, CTL_T_NAMED_U64 = 0x0020, CTL_T_NAMED_I64 = 0x0021, CTL_T_NAMED_TEXT = 0x0022,
    CTL_T_NAMED_BOOL = 0x0023, CTL_T_RECORD = 0x0030
};
#define CTL_TLV_HDR 6
typedef struct {
    uint16_t tag;
    uint32_t len;
    const uint8_t *val;
} ctl_tlv_t;
/* 1 a TLV, 0 the end, CTL_ERR one that runs past the end */
int ctl_tlv_next(const uint8_t *b, size_t len, size_t *off, ctl_tlv_t *t);
/* the rules of 12.2 over a whole body: lengths, tags that must be understood, a tag twice, nesting, the number of TLVs */
int ctl_tlv_check(const uint8_t *b, size_t len);
/* the first TLV with this tag; false if there is none (the body has passed ctl_tlv_check) */
bool ctl_tlv_find(const uint8_t *b, size_t len, uint16_t tag, ctl_tlv_t *t);
int ctl_tlv_put(uint8_t *b, size_t cap, size_t *off, uint16_t tag, const void *val, size_t len);
int ctl_tlv_put_u32(uint8_t *b, size_t cap, size_t *off, uint16_t tag, uint32_t v);
/* NAMED_*: val is the 8-byte integer, the text or the byte of the value */
int ctl_tlv_put_named(uint8_t *b, size_t cap, size_t *off, uint16_t tag, const char *name, const void *val, size_t len);
/* the name and the value inside a NAMED_* TLV that passed ctl_tlv_check */
void ctl_tlv_named(const ctl_tlv_t *t, const uint8_t **name, size_t *name_len, const uint8_t **val, size_t *val_len);

/* --- bulk messages (13.2) ---------------------------------------------------------------------------------------------------------------- */
enum { CTL_B_GET = 1, CTL_B_PUT = 2, CTL_B_HEADER = 3, CTL_B_CHUNK = 4, CTL_B_END = 5, CTL_B_NACK = 6, CTL_B_DONE = 7, CTL_B_EXT = 8, CTL_B_ACCEPT = 9 };
enum { CTL_END_COMPLETE = 0, CTL_END_PARTIAL = 1, CTL_END_ABORTED = 2 };
#define CTL_BULK_MSG_HDR 8
#define CTL_BULK_CHUNK_HDR 56                    /* index and chunk_hash */
#define CTL_BULK_CTRL_MAX 2058                   /* the largest control message, its header included (11.5) */
#define CTL_BULK_NACK_MAX 256
#define CTL_BULK_HASH_SHA384 1
#define CTL_CHUNK_MIN 16384u
#define CTL_CHUNK_MAX 1048576u
#define CTL_CHUNK_DEFAULT 65536u
#define CTL_BULK_TOTAL_MAX (1ULL << 40)
#define CTL_BULK_TYPE_TEST 0xFF00

/* one struct for GET, PUT, HEADER and ACCEPT: each uses the fields its row of 13.2 names */
typedef struct {
    uint16_t object_type, status;
    uint8_t hash_alg;
    uint32_t chunk_size;                         /* GET: max_chunk */
    uint64_t total_len, start_chunk;
    uint8_t transfer_id[16], object_id[CTL_HASH_LEN], object_hash[CTL_HASH_LEN], chunk_root[CTL_HASH_LEN];
} ctl_bulk_desc_t;

typedef struct {
    uint8_t type;
    uint32_t len;                                /* of the body */
    union {
        ctl_bulk_desc_t desc;                    /* GET, PUT, HEADER, ACCEPT */
        struct { uint8_t end; uint16_t status; uint64_t next_chunk; } end;
        struct { uint16_t n; const uint8_t *idx; } nack;                 /* n x 8 bytes */
        struct { uint16_t status; const uint8_t *hash; } done;
        struct { uint16_t type; const uint8_t *data; size_t len; } ext;
        struct { uint64_t index; const uint8_t *hash; } chunk;           /* the data follows the first 56 bytes */
    } u;
} ctl_bulk_msg_t;

/* type, reserved and length: CTL_ERR for an unknown type or a length its type cannot have */
int ctl_bulk_hdr_get(const uint8_t in[CTL_BULK_MSG_HDR], uint8_t *type, uint32_t *len);
void ctl_bulk_hdr_put(uint8_t out[CTL_BULK_MSG_HDR], uint8_t type, uint32_t len);
/* the body of a control message (all of it), or the first 56 bytes of a chunk */
int ctl_bulk_body_get(uint8_t type, const uint8_t *body, size_t len, ctl_bulk_msg_t *m);
/* whole control messages with their header: the bytes written */
size_t ctl_bulk_put_desc(uint8_t *out, uint8_t type, const ctl_bulk_desc_t *d);          /* GET, PUT, HEADER, ACCEPT: up to 168 bytes */
size_t ctl_bulk_put_end(uint8_t *out, uint8_t end, uint16_t status, uint64_t next_chunk);
size_t ctl_bulk_put_nack(uint8_t *out, const uint64_t *idx, unsigned n);
size_t ctl_bulk_put_done(uint8_t *out, uint16_t status, const uint8_t hash[CTL_HASH_LEN]);
bool ctl_chunk_size_ok(uint32_t size);           /* a power of two from 16 KiB to 1 MiB */

/* --- status codes (12.6), also the codes of RESET_STREAM and STOP_STREAM ------------------------------------------------------------------ */
enum {
    CTL_ST_OK = 0, CTL_ST_IN_PROGRESS = 1, CTL_ST_DENIED = 2, CTL_ST_UNKNOWN_OP = 3, CTL_ST_BAD_REQUEST = 4, CTL_ST_NOT_FOUND = 5,
    CTL_ST_AMBIGUOUS_VIEW = 6, CTL_ST_PRECONDITION = 7, CTL_ST_BUSY = 8, CTL_ST_TIMEOUT = 9, CTL_ST_FAILED = 10,
    CTL_ST_INSTANCE_CHANGED = 11, CTL_ST_BACKEND_DOWN = 12, CTL_ST_POSTPONED = 13, CTL_ST_TOO_LARGE = 14, CTL_ST_MAX = 14
};
const char *ctl_status_name(uint16_t status);

#endif
