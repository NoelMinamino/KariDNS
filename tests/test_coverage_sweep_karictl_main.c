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

/* support-report (0.8 B4): the reply that is longer than the limit is known to be cut although only comment lines came (they are dropped later), and
 * a signal while the report is written removes the file (called here with a signal that is ignored by default, so that the test goes on) */
int karictl_test_support_report(void) {
    int fds[2], ok = 1;
    for (int big = 0; big < 2; big++) {
        if (pipe(fds) != 0) return 0;
        const pid_t pid = fork();
        if (pid == 0) {
            close(fds[0]);
            for (int i = 0; i < (big ? 150000 : 100); i++) if (write(fds[1], "# HELP xy\n", 10) != 10) _exit(1);
            _exit(0);
        }
        close(fds[1]);
        kr_buf_t b = { 0 };
        int st = -1;
        const bool cut = sr_read_reply(fds[0], &b);
        close(fds[0]);
        if (pid < 0 || waitpid(pid, &st, 0) != pid || st != 0) ok = 0;
        if (cut != (big == 1) || b.len > SR_SECTION_MAX || b.len < 1000 || b.p[b.len - 1] != '\n') { fprintf(stderr, "sr_read_reply: big %d cut %d %zu bytes\n", big, cut, b.len); ok = 0; }
        sr_drop_comments(&b);
        if (b.len != 0) ok = 0;
        kr_buf_free(&b);
    }
    char p[] = "/tmp/karictl_signal.XXXXXX";
    const int fd = mkstemp(p);
    if (fd < 0) return 0;
    close(fd);
    g_sr_path = p;
    sr_on_signal(SIGURG);
    g_sr_path = NULL;
    if (access(p, F_OK) == 0) { fprintf(stderr, "sr_on_signal: %s is still there\n", p); unlink(p); ok = 0; }
    return ok;
}
