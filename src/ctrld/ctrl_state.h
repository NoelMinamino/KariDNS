#ifndef CTRL_STATE_H
#define CTRL_STATE_H

/*
 * ctrl_state.h - the state files of karidns-ctrl: how they are written so that a crash leaves a whole one, and what is in them (docs/kdctl1-spec.md 14.5).
 *
 *   server.key, client.key   "KCSK" / "KCCK", version, flags, reserved (2), seed (32), next seed (32), SHA-384 of all that
 *   peers                    "KCPR", version, reserved (3), length (8), TLVs, SHA-384 of all that
 *   replay                   the records of ctl_replay.h, of a fixed size
 *
 * An unknown version or an unknown TLV is an error: an old program must not drop rights or revocations that it does not understand.
 */

#include "ctl_hs.h"

/* The new file has taken the place of the old one, but the directory could not be made durable: a crash can bring the old one back.  Neither "stored" nor
 * "not stored" is true, so the program ends, and the next start reads the one that is there. */
#define CTRL_ERR_TORN (-20)

/* --- files, all through a descriptor of the directory ------------------------------------------------------------------------------------------------- */

/* Opens a state directory: no symbolic link, owned by this user, mode 0700.  make: it is created when it does not exist.  -1: err */
int st_dir_open(int at, const char *path, bool make, char *err, size_t errlen);
/* write() of everything, also when it comes back early (a pipe, a signal).  On a non-blocking descriptor that is full it waits until `until` (monotonic, in microseconds).  false: errno */
bool st_write_all(int fd, const void *p, size_t n, uint64_t until);
/* Replaces the file as a whole: temporary file, fsync, rename, fsync of the directory.  CTL_OK; CTL_ERR_IO: the old file is as it was; CTRL_ERR_TORN */
int st_write(int dir, const char *name, const void *p, size_t n);
/* The whole file in memory of malloc() (free with st_free(), which wipes it).  CTL_ERR_NOT_FOUND; CTL_ERR_LIMIT: more than max; CTL_ERR_IO */
int st_read(int dir, const char *name, size_t max, uint8_t **out, size_t *len);
void st_free(uint8_t *p, size_t len);
/* The names in a directory, but those that begin with a dot: one after the other, each with its NUL, and an empty one at the end.  NULL: errno.  free() it */
char *st_list(int dir);

/* --- a key file ------------------------------------------------------------------------------------------------------------------------------------------------- */
#define ST_KEY_LEN 120
#define ST_SERVER_KEY "KCSK"
#define ST_CLIENT_KEY "KCCK"
typedef struct {
    uint8_t seed[CTL_SIGSEED_LEN], next[CTL_SIGSEED_LEN];
    bool have_next;
} st_key_t;
int st_key_put(ctl_crypto_t *c, uint8_t out[ST_KEY_LEN], const char *magic, const uint8_t *seed, const uint8_t *next);
int st_key_get(ctl_crypto_t *c, const uint8_t *in, size_t len, const char *magic, st_key_t *k);

/* The format version in the header of a key file (ST_SERVER_KEY, ST_CLIENT_KEY) or of `peers` (ST_PEERS); -1: this is not such a file */
#define ST_PEERS "KCPR"
#define ST_VERSION 1
int st_version(const uint8_t *in, size_t len, const char *magic);

/* --- peers -------------------------------------------------------------------------------------------------------------------------------------------------------------- */
#define ST_PEERS_MAX ((size_t)CTL_PEERS * (2 * 2616 + 512) + (size_t)CTL_REVOKED_MAX * CTL_HASH_LEN + 1024)
/* what the responder has in memory now, as a file; the caller frees *out */
int st_peers_put(ctl_crypto_t *c, const ctl_resp_t *r, uint8_t **out, size_t *len);
/* The whole file is checked before the first peer is loaded.  CTL_ERR: it is damaged, or says something that cannot be; r is of no use then */
int st_peers_load(ctl_crypto_t *c, const uint8_t *in, size_t len, ctl_resp_t *r, ctl_now_t now);

/* --- replay --------------------------------------------------------------------------------------------------------------------------------------------------------------- */
/* Opens the file and gives it its full size.  What was in it is in buf (CTL_REPLAY_FILE octets) and *have: with a wrong size a part of the records is missing, and their
 * locators go into recovery (ctl_replay_load()).  -1: errno */
int st_replay_open(int dir, uint8_t *buf, size_t *have);
/* pwrite() and fdatasync() of one record: ctl_replay_write_fn without its arg */
int st_replay_write(int fd, size_t off, const uint8_t rec[CTL_REPLAY_REC]);

#endif
