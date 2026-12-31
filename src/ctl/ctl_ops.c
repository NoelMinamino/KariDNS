/*
 * ctl_ops.c - the operations of the control RPC and the rights they need (docs/kdctl1-spec.md 12.3, 12.4).  See ctl_rpc.h.  Without a crypto library: the server has it too.
 */
#include "ctl_rpc.h"

#define SMALL CTL_POOL_SMALL
#define KIB 1024u
#define READS CTL_OPF_BACKEND
#define CHANGES (CTL_OPF_BACKEND | CTL_OPF_CHANGES)

/* The local-only commands of 12.3 have no number, so they cannot be asked for. */
static const ctl_op_t OPS[] = {
    { CTL_OP_HELLO, 0, 0, 16 * KIB, "hello" },                           /* NEXT_KEY makes it 12 KiB */
    { CTL_OP_RESULT, 0, 0, SMALL, "result" },
    { CTL_OP_STATUS, CTL_R_READ, READS, SMALL, "status" },
    { CTL_OP_ZONESTATUS, CTL_R_READ, READS, SMALL, "zonestatus" },
    { CTL_OP_OBSERVATORY, CTL_R_READ, READS, SMALL, "observatory" },
    { CTL_OP_STATS, CTL_R_READ, READS, 64 * KIB, "stats" },
    { CTL_OP_OBSPAGE, CTL_R_READ, READS, 256 * KIB, "obspage" },
    { CTL_OP_DBSTATUS, CTL_R_READ, READS, 64 * KIB, "dbstatus" },
    { CTL_OP_STORE, CTL_R_READ, READS, 64 * KIB, "store" },
    { CTL_OP_IPCSTATS, CTL_R_READ, READS, 64 * KIB, "ipcstats" },
    { CTL_OP_PLUGINS, CTL_R_READ, READS, 64 * KIB, "plugins" },
    { CTL_OP_REPLSTATUS, CTL_R_READ, READS, 64 * KIB, "replstatus" },
    { CTL_OP_RELOAD, CTL_R_RELOAD, CHANGES | CTL_OPF_ALONE, SMALL, "reload" },
    { CTL_OP_RELOAD_ZONE, CTL_R_RELOAD_ZONE, CHANGES, SMALL, "reload-zone" },
    { CTL_OP_RECONFIG, CTL_R_RECONFIG, CHANGES | CTL_OPF_ALONE, SMALL, "reconfig" },
    { CTL_OP_NOTIFY, CTL_R_NOTIFY, CHANGES, SMALL, "notify" },
    { CTL_OP_RETRANSFER, CTL_R_RETRANSFER, CHANGES, SMALL, "retransfer" },
    { CTL_OP_ROLLBACK, CTL_R_ROLLBACK, CHANGES, SMALL, "rollback" },
    { CTL_OP_KEY_ROTATE, 0, CTL_OPF_CHANGES, SMALL, "key-rotate" },
    { CTL_OP_KEY_NEXT_ACK, 0, CTL_OPF_CHANGES, SMALL, "key-next-ack" },
    { CTL_OP_ENROLL_CONFIRM, 0, 0, SMALL, "enroll-confirm" },            /* asking again gives the state of the window, not a stored answer */
    { CTL_OP_REPL_HEAD, CTL_R_BULK_GET, CTL_OPF_FEED, SMALL, "repl-head" },
    { CTL_OP_REPL_CHANGES, CTL_R_BULK_GET, CTL_OPF_FEED, 64 * KIB, "repl-changes" },
    { CTL_OP_REPL_PLAN, CTL_R_BULK_GET, CTL_OPF_FEED, 64 * KIB, "repl-plan" },
    { CTL_OP_REPL_BUCKETS, CTL_R_BULK_GET, CTL_OPF_FEED, 64 * KIB, "repl-buckets" },
    { CTL_OP_REPL_EXPIRE, CTL_R_BULK_GET, CTL_OPF_FEED, 64 * KIB, "repl-expire" },
};
#define NOPS (sizeof(OPS) / sizeof(OPS[0]))

static const char *const RIGHTS[] = { "read", "reload", "reload-zone", "reconfig", "notify", "retransfer", "rollback", "bulk-get" };
#define NRIGHTS (sizeof(RIGHTS) / sizeof(RIGHTS[0]))

uint32_t ctl_right_from_name(const char *name) {
    for (size_t i = 0; i < NRIGHTS; i++) if (strcmp(name, RIGHTS[i]) == 0) return 1u << i;
    return 0;
}

const char *ctl_right_name(uint32_t right) {
    for (size_t i = 0; i < NRIGHTS; i++) if (right == 1u << i) return RIGHTS[i];
    return NULL;
}

const ctl_op_t *ctl_op_find(uint16_t op) {
    for (size_t i = 0; i < NOPS; i++) if (OPS[i].op == op) return &OPS[i];
    return NULL;
}

const ctl_op_t *ctl_op_by_name(const char *name) {
    for (size_t i = 0; i < NOPS; i++) if (strcmp(OPS[i].name, name) == 0) return &OPS[i];
    return NULL;
}
