#ifndef DAG_BATCH_H
#define DAG_BATCH_H

#include "dag_internal.h"

int execute_batch_spec(const query_spec_t *spec, int (*cmdline)(void *ctx, const query_spec_t *run), void *ctx);

#endif /* DAG_BATCH_H */
