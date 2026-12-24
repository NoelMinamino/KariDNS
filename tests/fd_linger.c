/*
 * fd_linger.c - who sends a TCP socket with SO_LINGER (linger_sock.h) to karidns on one of its unix sockets (tests/run_fd_linger_test.sh, which compiles it).
 *
 *   fd_linger peer                    the other end of all these connections: says its port, reads nothing, ends with SIGTERM
 *   fd_linger send PORT SEC SOCKET N  N connections to SOCKET, a descriptor with a linger of SEC seconds in each; says "sent N", keeps them open until SIGTERM
 *   fd_linger collector PORT SEC SOCKET GO   a dnstap collector that answers the first READY of every connection with such a descriptor
 *   karidns-dbloader ...              (compiled with -DHOSTILE_DIR and -DREAL_LOADER) a loader: while HOSTILE_DIR/fd has "FD PORT SEC" it sends one on FD and ends, else it is the real one
 *
 * The last close() has to be the one of karidns, not the one of this program: if karidns reads the message before the close() here, this program waits.  So the test stops the process that reads
 * (SIGSTOP) while something is sent.  The collector and the loader say "ready" and wait for the file GO (the loader: HOSTILE_DIR/go), which the test makes once the reader is stopped.
 */
#include "linger_sock.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/un.h>

static void wait_for(const char *file) {
    while (access(file, F_OK) != 0) usleep(10000);
}

static int unix_sock(const char *path, struct sockaddr_un *u) {
    memset(u, 0, sizeof(*u));
    u->sun_family = AF_UNIX;
    snprintf(u->sun_path, sizeof(u->sun_path), "%s", path);
    return socket(AF_UNIX, SOCK_STREAM, 0);
}

int main(int argc, char **argv) {
    struct sockaddr_un u;
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef HOSTILE_DIR
    int fd = -1, port = 0, sec = 0;
    FILE *f = fopen(HOSTILE_DIR "/fd", "r");
    if (f && fscanf(f, "%d %d %d", &fd, &port, &sec) == 3) {
        fprintf(stderr, "<4>[DB] HOSTILE: ready\n");
        wait_for(HOSTILE_DIR "/go");
        const bool ok = linger_send(fd, linger_sock(sec, port));
        fprintf(stderr, "<4>[DB] HOSTILE: a descriptor on %d: %s\n", fd, ok ? "sent" : "not sent");
        sleep(2);                         /* (the Backend reads it while this process is there) */
        return 1;
    }
    if (f) fclose(f);
    (void)argc;
    (void)u;
    (void)unix_sock;
    execv(REAL_LOADER, argv);
    perror(REAL_LOADER);
    return 1;
#else
    if (argc > 1 && strcmp(argv[1], "peer") == 0) {
        int port;
        const int l = linger_peer(&port);
        listen(l, 128);
        printf("%d\n", port);
        for (;;)                          /* (taken, so that the queue does not fill, and never read) */
            if (accept(l, NULL, NULL) < 0) usleep(10000);
    }
    if (argc < 5) return 2;
    const int port = atoi(argv[2]), sec = atoi(argv[3]);
    int s = unix_sock(argv[4], &u);
    if (strcmp(argv[1], "send") == 0 && argc > 5) {
        const int n = atoi(argv[5]);
        int sent = 0;
        for (int i = 0; i < n; i++) {
            if (i > 0) s = unix_sock(argv[4], &u);
            if (connect(s, (struct sockaddr *)&u, sizeof(u)) != 0) {
                perror(argv[4]);
                return 1;
            }
            if (linger_send(s, linger_sock(sec, port))) sent++;
        }
        printf("sent %d\n", sent);
        for (;;) pause();
    }
    if (strcmp(argv[1], "collector") == 0 && argc > 5) {
        if (bind(s, (struct sockaddr *)&u, sizeof(u)) != 0 || chmod(argv[4], 0777) != 0 || listen(s, 5) != 0) {
            perror(argv[4]);
            return 1;
        }
        printf("listening\n");
        for (;;) {
            char ready[100];
            const int c = accept(s, NULL, NULL);
            if (c < 0 || read(c, ready, sizeof(ready)) <= 0) continue;
            printf("ready\n");
            wait_for(argv[5]);
            printf("%s\n", linger_send(c, linger_sock(sec, port)) ? "sent" : "not sent");
        }
    }
    return 2;
#endif
}
