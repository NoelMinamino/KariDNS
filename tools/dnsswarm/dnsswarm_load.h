/* dnsswarm: what the clients ask for and when.  No I/O but the reading of the name file; the time is the caller's. */
#ifndef DNSSWARM_LOAD_H
#define DNSSWARM_LOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dq_text.h"

/* ---------------------------------------------------------------- the names, the most popular one first */
typedef struct { uint32_t off; uint16_t qtype; uint8_t nlen; } sw_name_t;   /* qtype 0: drawn from the type list */
typedef struct {
    uint8_t *buf;
    size_t len, bcap;
    sw_name_t *n;
    size_t count, ncap;
    double *cum;               /* the popularity, added up (Zipf) */
    unsigned ntypes;
    uint16_t types[DQ_MAXTYPES];
    uint32_t weights[DQ_MAXTYPES], wsum;
    double miss;               /* the share of lookups for a name that does not exist */
} sw_names_t;

/* one "name [type]"; 0 = ok */
int sw_names_add(sw_names_t *t, const char *name, const char *type, char *err, size_t errlen);
/* a text of lines "name [type]"; '#' and ';' start a comment line */
int sw_names_text(sw_names_t *t, const char *s, size_t len, char *err, size_t errlen);
int sw_names_file(sw_names_t *t, const char *path, char *err, size_t errlen);
/* the popularity (name k has the weight 1 / k^zipf; 0: all alike), the types and the misses; after the last name */
int sw_names_ready(sw_names_t *t, double zipf, const char *qtypes, double miss, char *err, size_t errlen);
void sw_names_free(sw_names_t *t);
/* draws a lookup: the name in out (255 octets), its length and type.  hottest: the first name of the list, never a miss */
size_t sw_names_draw(const sw_names_t *t, uint64_t *rng, bool hottest, uint8_t *out, uint16_t *qtype);

/* ---------------------------------------------------------------- the arrivals of one thread */
typedef struct {
    double rate;               /* lookups per second of this thread, on average (0: none but the synchronised ones) */
    uint64_t on_ns, off_ns;    /* bursts: arrivals in on_ns out of every on_ns + off_ns, at the rate that keeps the average (off_ns 0: none) */
    uint64_t flash_at, flash_len;   /* a flash crowd: from flash_at on, for flash_len, flash_factor - 1 times the rate more, all for the first name */
    double flash_factor;
    uint64_t sync_ns;          /* every sync_ns every client asks for the first name at the same moment (a popular name that expires everywhere at once) */
    unsigned nclients;         /* of this thread */
} sw_arrcfg_t;
enum { SW_ARR_NONE = 0, SW_ARR_BASE, SW_ARR_FLASH, SW_ARR_SYNC };
typedef struct {
    sw_arrcfg_t c;
    uint64_t rng;
    double base_t, flash_t;    /* the time of the next one, in ns of its own clock */
    uint64_t sync_t;
    unsigned sync_i;
} sw_arr_t;
void sw_arr_init(sw_arr_t *a, const sw_arrcfg_t *c, uint64_t seed);
/* the time (ns since the start) of the next arrival, UINT64_MAX = no more */
uint64_t sw_arr_peek(const sw_arr_t *a, int *kind);
/* takes it: its kind, and the client that asks */
int sw_arr_take(sw_arr_t *a, unsigned *client);

#endif
