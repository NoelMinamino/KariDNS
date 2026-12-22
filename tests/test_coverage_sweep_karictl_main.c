/* Compiles tools/admin/karictl.c into test_coverage_sweep_tools with main() renamed,
 * so the sweep can drive karictl's real command-line flow. */
#define main karictl_main
#include "../tools/admin/karictl.c"

/* external audit 2026-12 (F-29): the text of a line the server did not finish ends with a NUL (karictl prints it) */
int karictl_test_read_line_ends(void) {
    int sv[2];
    char buf[128];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    memset(buf, 'X', sizeof(buf));
    close(sv[1]);                                          /* closed before a line */
    int ok = !ctl_read_line(sv[0], buf, sizeof(buf)) && buf[0] == '\0';
    close(sv[0]);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    memset(buf, 'X', sizeof(buf));
    if (send(sv[1], "ab", 2, 0) != 2) ok = 0;
    close(sv[1]);                                          /* closed in the middle of one */
    ok = ok && !ctl_read_line(sv[0], buf, sizeof(buf)) && strcmp(buf, "ab") == 0;
    close(sv[0]);
    return ok;
}
