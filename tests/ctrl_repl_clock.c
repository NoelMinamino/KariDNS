/*
 * ctrl_repl_clock.c - src/ctrld/ctrl_repl.c with the clock of tests/ctrl_sub_world.h: for how long the place of an object that nobody has read to its end is kept.  And one of them can be on a
 * file system that is nearly full.
 */
#include <sys/param.h>
#include <sys/mount.h>
#include <time.h>

#define REPL_PAGE 900                            /* octets: a list of times has many pages */
#include "../src/ctrld/ctrl_repl.h"
#include "../src/ctrld/ctrl_up.h"

ctl_now_t w_now(void);
static int w_gettime(clockid_t id, struct timespec *t) {
    const uint64_t mono = w_now().mono;
    (void)id;
    *t = (struct timespec){ (time_t)(mono / CTL_SEC), (long)(mono % CTL_SEC * 1000) };
    return 0;
}
extern const ctrl_repl_t *w_full;
static int w_fstatfs(int fd, struct statfs *b);
#define clock_gettime w_gettime
#define fstatfs w_fstatfs
#include "../src/ctrld/ctrl_repl.c"
#undef fstatfs

/* the process waits, and there is nothing in its pipe: what is written now is read at once */
void w_waits(ctrl_repl_t *r);
void w_waits(ctrl_repl_t *r) { if (r->ilen == 0) r->empty = w_now().mono; }
/* the id of the manifest of the first feed */
void w_feed_id(const ctrl_repl_t *r, uint8_t id[KRM_ID_LEN]);
void w_feed_id(const ctrl_repl_t *r, uint8_t id[KRM_ID_LEN]) { memcpy(id, r->feed[0].id, KRM_ID_LEN); }
/* what REPL_CHANGES of the first feed says */
bool w_feed_changes(const ctrl_repl_t *r, const uint8_t *from, uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN]);
bool w_feed_changes(const ctrl_repl_t *r, const uint8_t *from, uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN]) {
    uint32_t left;
    ctl_when_t until;
    return feed_changes(&r->feed[0], "me", from, out, cap, len, to, &left, &until);
}

static int w_fstatfs(int fd, struct statfs *b) {
    const int rc = fstatfs(fd, b);
    if (rc == 0 && w_full && fd == w_full->spool) b->f_bavail = b->f_blocks / 11;
    return rc;
}
