#ifndef CTL_BULK_H
#define CTL_BULK_H

/*
 * ctl_bulk.h - transfer of one object on a bulk stream (docs/kdctl1-spec.md 13).
 *
 * The object is read and written through callbacks, one piece at a time.  A receiver hands nothing over: the object is valid only when the
 * result is CTL_BULK_COMPLETE, that is, after every chunk hash, chunk_root and object_hash were right.
 */

#include "ctl_keys.h"
#include "ctl_stream.h"

#define CTL_BULK_REPEATS 3                       /* of one chunk */
#define CTL_BULK_WAITING (4u << 20)              /* bytes requested again and not repeated yet */
#define CTL_BULK_REPEATED 1024                   /* different chunks in one transfer */
#define CTL_BULK_VERIFY_EXTRA 64
#define CTL_BULK_ALIVE (10 * CTL_SEC)            /* how often a receiver that reads back kept chunks shows that it goes on */
#define CTL_BULK_IDLE (20 * CTL_SEC)             /* so long the object may say AGAIN without a byte: less than the 30 s of 11.2, so that the other side is told and need not guess */

/* n bytes at this offset of the object; CTL_OK or an error, which ends the transfer.  CTL_ERR_AGAIN: not now, and nothing was done; the same call comes with a later ctl_bulk_pump(),
 * which the owner calls when it can go on.  A sender whose object says nothing else for CTL_BULK_IDLE ends with PARTIAL (in the middle of a chunk: ABORTED, BUSY), a receiver with
 * ABORTED and BUSY; both can be resumed */
typedef int (*ctl_bulk_read_fn)(void *arg, uint64_t off, uint8_t *p, size_t n);
typedef int (*ctl_bulk_write_fn)(void *arg, uint64_t off, const uint8_t *p, size_t n);
typedef struct {
    ctl_bulk_read_fn read;                       /* a receiver reads back what it has written, for the hashes */
    ctl_bulk_write_fn write;                     /* receiver only */
    void *arg;
} ctl_bulk_io_t;

typedef enum {
    CTL_BULK_RUNNING = 0,
    CTL_BULK_COMPLETE,
    CTL_BULK_PARTIAL,                            /* a planned stop: resume at `resume` */
    CTL_BULK_ABORTED                             /* see `status`; a receiver may keep the chunks below `resume` */
} ctl_bulk_result_t;

typedef struct {
    uint64_t index;
    uint8_t tries;
    bool asked;
} ctl_bulk_chunk_t;

/* the hash of a stored chunk of which a part has been read */
typedef struct {
    ctl_hasher_t *h;                             /* NULL: none */
    uint64_t index;
    uint32_t off;
} ctl_bulk_part_t;

typedef struct {
    ctl_crypto_t *c;
    ctl_conn_t *conn;
    uint32_t stream;
    bool sender, started;                        /* started: BULK_HEADER was sent or has come */
    bool fin_pending;
    uint64_t half_base, half_at;                 /* receiver: where half of the window had been used the last time, and when */
    ctl_bulk_io_t io;
    ctl_bulk_desc_t d;
    uint64_t chunks;
    uint64_t next;                               /* the first chunk that was not sent, or has not come */
    ctl_bulk_result_t result;
    uint16_t status;
    uint32_t accept_chunk;                       /* sender: chunk_size of a BULK_ACCEPT with TOO_LARGE */
    uint64_t resume;
    uint64_t total_max;                          /* receiver: its limit for this type */
    bool complete;                               /* COMPLETE was sent, or has come */
    ctl_bulk_part_t part;
    uint64_t idle_since;                         /* the object says AGAIN since then; 0: it does not */
    /* sender: the chunk that goes out, and those that were asked for again */
    bool stop;                                   /* set by the caller: end with PARTIAL at the next chunk boundary */
    bool out;
    uint64_t out_index;
    uint32_t out_off, out_len;
    /* chunks sent again (sender), chunks missing (receiver) */
    ctl_bulk_chunk_t *again;
    unsigned nagain;
    uint64_t waiting;                            /* bytes */
    /* receiver */
    bool resumed;                                /* d holds values that BULK_HEADER must repeat */
    uint32_t max_chunk;
    uint8_t *buf;                                /* chunk_size + 64 */
    uint32_t buf_cap, buf_need, buf_got;         /* buf_need 0: between two messages */
    uint32_t held;                               /* the buffer has a good chunk of so many bytes that could not be stored yet: nothing more is read from the stream */
    uint64_t hashed;                             /* chunks in the two running hashes */
    uint64_t alive_at;                           /* the next ctl_stream_alive() */
    ctl_hasher_t *h_object, *h_root;
} ctl_bulk_t;

int ctl_bulk_chunk_hash(ctl_crypto_t *c, uint64_t index, const uint8_t *p, size_t n, uint8_t out[CTL_HASH_LEN]);
/* fills object_hash and chunk_root of d from its total_len and chunk_size.  All of the object has to be there: CTL_ERR_AGAIN is an error here */
int ctl_bulk_describe(ctl_crypto_t *c, const ctl_bulk_io_t *io, ctl_bulk_desc_t *d);
/* The same for an object that is being made: its octets in their order, in pieces of any size */
typedef struct {
    ctl_crypto_t *c;
    ctl_hasher_t *whole, *root, *part;           /* part: of the chunk that is not full yet */
    uint32_t chunk;
    uint64_t len;
} ctl_bulk_sum_t;
int ctl_bulk_sum_start(ctl_bulk_sum_t *s, ctl_crypto_t *c, uint32_t chunk);
int ctl_bulk_sum_add(ctl_bulk_sum_t *s, const uint8_t *p, size_t n);
/* Fills hash_alg, chunk_size, total_len, object_hash and chunk_root of d (NULL: only the memory is given back).  After every start, also one that failed */
int ctl_bulk_sum_end(ctl_bulk_sum_t *s, ctl_bulk_desc_t *d);

/* the first message of a stream that the other side opened: 1 a GET or PUT in *type and *d, 0 not yet, CTL_ERR: reset the stream */
int ctl_bulk_first(ctl_conn_t *c, ctl_stream_t *s, uint8_t *type, ctl_bulk_desc_t *d);
/* the refusal of a GET (BULK_END, ABORTED) or PUT (BULK_ACCEPT).  chunk_size: only for a PUT with TOO_LARGE, see 13.2; else 0. */
void ctl_bulk_refuse(ctl_conn_t *c, ctl_stream_t *s, uint64_t mono, uint8_t type, uint16_t status, uint32_t chunk_size);

/* The four starts.  CTL_ERR_BUSY: no stream or no memory; no message was sent, and b needs no ctl_bulk_free().
 * put, give: d is the whole description of the object.  get: `want` has object_type, object_id, chunk_size (= max_chunk) and start_chunk, and
 * `kept` the values of the interrupted transfer that it resumes, or NULL.  take: d is what came in BULK_PUT, with start_chunk set. */
int ctl_bulk_put(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *d, const ctl_bulk_io_t *io);
int ctl_bulk_give(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, ctl_stream_t *s, uint64_t mono, const ctl_bulk_desc_t *d, const ctl_bulk_io_t *io);
int ctl_bulk_get(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *want, const ctl_bulk_desc_t *kept, uint64_t total_max, const ctl_bulk_io_t *io);
int ctl_bulk_take(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, ctl_stream_t *s, uint64_t mono, const ctl_bulk_desc_t *d, uint64_t total_max, const ctl_bulk_io_t *io);
/* where a PUT resumes: `have` chunks if everything is the same as in the kept transfer, else 0 (13.4) */
uint64_t ctl_bulk_resume_at(const ctl_bulk_desc_t *put, const ctl_bulk_desc_t *kept, uint64_t have);

/* For a receiver that hands its chunks on and cannot read them back (io->read NULL): what it keeps of a transfer that broke off are the two running hashes, and what the object is.  Its
 * io->write has to take the chunks in their order only, and give an error for any other one */
typedef struct {
    ctl_bulk_desc_t d;
    uint64_t have;                               /* chunks that were written; 0: nothing is kept */
    ctl_hasher_t *h_object, *h_root;
} ctl_bulk_kept_t;
/* Fills k, which is empty, from a transfer that nobody pumps any more; ctl_bulk_free() has to follow */
void ctl_bulk_keep(ctl_bulk_t *b, ctl_bulk_kept_t *k);
/* ctl_bulk_get() behind what is kept, from 0 on if k is empty.  CTL_OK: the transfer has it now, and k is empty; else k is as it was, and b needs no ctl_bulk_free() */
int ctl_bulk_get_on(ctl_bulk_t *b, ctl_crypto_t *c, ctl_conn_t *conn, uint64_t mono, const ctl_bulk_desc_t *want, ctl_bulk_kept_t *k, uint64_t total_max, const ctl_bulk_io_t *io);
void ctl_bulk_kept_free(ctl_bulk_kept_t *k);

/* Moves the transfer on; after each packet in, each packet out and each timer.  A receiver that has kept chunks left to read back does a few of them per
 * call; until they are done ctl_conn_deadline() is `now`, so the timer brings the next call. */
ctl_bulk_result_t ctl_bulk_pump(ctl_bulk_t *b, uint64_t mono);
/* Of a transfer that runs: the first chunk that a receiver does not have yet; 0 for a sender.  When its session ends before it does, nobody else says it */
uint64_t ctl_bulk_resume(const ctl_bulk_t *b);
void ctl_bulk_free(ctl_bulk_t *b);

#endif
