#ifndef DAG_BATCH_H
#define DAG_BATCH_H

#include "dag_internal.h"

/* The queries of the command line, which go out before the file's.  read: all of them, with run as what holds for every query (-1: one cannot be read, none goes out).  ask: sends them
 * and returns their exit status */
typedef struct {
    int (*read)(void *ctx, const query_spec_t *run);
    int (*ask)(void *ctx);
    void *ctx;
} dag_cmdline_t;

int execute_batch_spec(const query_spec_t *spec, const dag_cmdline_t *cmdline);

#endif /* DAG_BATCH_H */
