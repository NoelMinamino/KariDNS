/*
 * ctrl_up_clock.c - src/ctrld/ctrl_up.c with the clock of tests/ctrl_sub_world.h.
 */
#include "../src/ctrld/ctrl_up.h"

ctl_now_t w_now(void);
#define cl_now w_now
#include "../src/ctrld/ctrl_up.c"
