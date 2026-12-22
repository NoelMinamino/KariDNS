/* dnsherd: what the clients ask for and when.  No I/O but the reading of the name file; the time is the caller's. */
#ifndef DNSHERD_LOAD_H
#define DNSHERD_LOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dq_text.h"

/* ---------------------------------------------------------------- the names, the most popular one first */
typedef struct { uint32_t off; uint16_t qtype; uint8_t nlen; } hd_name_t;   /* qtype 0: drawn from the type list */
typedef struct {
    uint8_t *buf;
    size_t len, bcap;
    hd_name_t *n;
    size_t count, ncap;
    double *cum;               /* the popularity, added up (Zipf) */
    unsigned ntypes;
    uint16_t types[DQ_MAXTYPES];
    uint32_t weights[DQ_MAXTYPES], wsum;
    double miss;               /* the share of lookups for a name that does not exist */
} hd_names_t;

/* one "name [type]"; 0 = ok */
int hd_names_add(hd_names_t *t, const char *name, const char *type, char *err, size_t errlen);
/* a text of lines "name [type]"; '#' and ';' start a comment line */
int hd_names_text(hd_names_t *t, const char *s, size_t len, char *err, size_t errlen);
int hd_names_file(hd_names_t *t, const char *path, char *err, size_t errlen);
/* the popularity (name k has the weight 1 / k^zipf; 0: all alike), the types and the misses; after the last name */
int hd_names_ready(hd_names_t *t, double zipf, const char *qtypes, double miss, char *err, size_t errlen);
void hd_names_free(hd_names_t *t);
/* draws a lookup: the name in out (255 octets), its length and type.  hottest: the first name of the list, never a miss */
size_t hd_names_draw(const hd_names_t *t, uint64_t *rng, bool hottest, uint8_t *out, uint16_t *qtype);

/* ---------------------------------------------------------------- the arrivals of one thread */
typedef struct {
    double rate;               /* lookups per second of this thread, on average (0: none but the synchronised ones) */
    uint64_t on_ns, off_ns;    /* bursts: arrivals in on_ns out of every on_ns + off_ns, at the rate that keeps the average (off_ns 0: none) */
    uint64_t flash_at, flash_len;   /* a flash crowd: from flash_at on, for flash_len, flash_factor - 1 times the rate more, all for the first name */
    double flash_factor;
    uint64_t sync_ns;          /* every sync_ns every client asks for the first name at the same moment (a popular name that expires everywhere at once) */
    unsigned nclients;         /* of this thread */
} hd_arrcfg_t;
enum { HD_ARR_NONE = 0, HD_ARR_BASE, HD_ARR_FLASH, HD_ARR_SYNC };
typedef struct {
    hd_arrcfg_t c;
    uint64_t rng;
    double base_t, flash_t;    /* the time of the next one, in ns of its own clock */
    uint64_t sync_t;
    unsigned sync_i;
} hd_arr_t;
void hd_arr_init(hd_arr_t *a, const hd_arrcfg_t *c, uint64_t seed);
/* the time (ns since the start) of the next arrival, UINT64_MAX = no more */
uint64_t hd_arr_peek(const hd_arr_t *a, int *kind);
/* takes it: its kind, and the client that asks */
int hd_arr_take(hd_arr_t *a, unsigned *client);

#endif
