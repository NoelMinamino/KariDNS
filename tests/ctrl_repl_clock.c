/*
 * ctrl_repl_clock.c - src/ctrld/ctrl_repl.c with the clock of tests/ctrl_sub_world.h: for how long the place of an object that nobody has read to its end is kept.
 */
#include <time.h>

#include "../src/ctrld/ctrl_up.h"

ctl_now_t w_now(void);
static int w_gettime(clockid_t id, struct timespec *t) {
    const uint64_t mono = w_now().mono;
    (void)id;
    *t = (struct timespec){ (time_t)(mono / CTL_SEC), (long)(mono % CTL_SEC * 1000) };
    return 0;
}
#define clock_gettime w_gettime
#include "../src/ctrld/ctrl_repl.c"
