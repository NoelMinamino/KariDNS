/*
 * ctrl_bulk_client.c - brings an object to a karidns-ctrl-test, or fetches one (tests/run_ctrl_bulk_test.sh; docs/kdctl1-spec.md 13), with the client code of karidns-ctrl.
 *
 *   ctrl_bulk_client STATE-DIR SERVER put SIZE SEED CHUNK SECONDS
 *   ctrl_bulk_client STATE-DIR SERVER get SIZE SEED CHUNK SECONDS FILE
 *
 * FILE keeps what has come, with the values of the object in front, so a later run goes on where this one was killed.  One line: "complete|partial|aborted|lost status=S start=C resume=C
 * seconds=N.NN srtt=US window=OCTETS packets=N lost=N events=N"; exit status 0 only for a complete object whose every octet is right.  From srtt on: what this side has sent, at the end.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ctrld/ctrl_client.h"
#include "ctl_rpc.h"
#include "ctrl_bulk_object.h"

typedef struct { char magic[8]; ctl_bulk_desc_t d; uint64_t have; } head_t;
#define HEAD 4096

static int g_fd = -1;
static int f_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    (void)arg;
    return pread(g_fd, p, n, (off_t)(HEAD + off)) == (ssize_t)n ? CTL_OK : CTL_ERR_IO;
}
static int f_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    (void)arg;
    return pwrite(g_fd, p, n, (off_t)(HEAD + off)) == (ssize_t)n ? CTL_OK : CTL_ERR_IO;
}

static bool right(const bulk_object_t *o) {
    static uint8_t a[65536], b[65536];
    for (uint64_t off = 0; off < o->size; off += sizeof(a)) {
        const size_t n = o->size - off < sizeof(a) ? (size_t)(o->size - off) : sizeof(a);
        if (f_read(NULL, off, a, n) != CTL_OK || bulk_object_read((void *)(uintptr_t)o, off, b, n) != CTL_OK || memcmp(a, b, n) != 0) return false;
    }
    return true;
}

int main(int argc, char **argv) {
    static client_t cl;
    static const char *const R[] = { "lost", "complete", "partial", "aborted" };
    const bool put = argc == 8 && strcmp(argv[3], "put") == 0, get = argc == 9 && strcmp(argv[3], "get") == 0;
    if (!put && !get) {
        fprintf(stderr, "usage: %s STATE-DIR SERVER put|get SIZE SEED CHUNK SECONDS [FILE]\n", argv[0]);
        return CL_LOCAL;
    }
    bulk_object_t o = { strtoull(argv[4], NULL, 10), strtoull(argv[5], NULL, 10) };
    const uint32_t chunk = (uint32_t)strtoul(argv[6], NULL, 10);
    int rc = cl_open(&cl, argv[1], (unsigned)atoi(argv[7]));
    if (rc == CL_OK) rc = cl_key_load(&cl, false);
    if (rc == CL_OK) rc = cl_profile_disk(&cl, argv[2]);
    if (rc == CL_OK) rc = cl_connect(&cl);
    const char *const buf = getenv("BULK_RCVBUF");      /* (to see what the receive buffer of the client has to do with the rate) */
    const int want = buf ? atoi(buf) : 0;
    if (rc == CL_OK && want && setsockopt(cl.sock, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want)) != 0) return CL_LOCAL;
    if (rc == CL_OK) rc = cl_session(&cl);
    if (rc != CL_OK) return rc;

    ctl_bulk_t b;
    ctl_bulk_desc_t d = { .object_type = CTL_BULK_TYPE_TEST, .chunk_size = chunk, .total_len = o.size };
    head_t h = { .magic = "KBULK1" };
    bulk_object_id(&o, d.object_id);
    if (put) {
        const ctl_bulk_io_t io = { bulk_object_read, NULL, &o };
        if (ctl_bulk_describe(cl.c, &io, &d) != CTL_OK) return CL_LOCAL;
        rc = ctl_bulk_put(&b, cl.c, &cl.s.conn, cl_now().mono, &d, &io);
    } else {
        const ctl_bulk_io_t io = { f_read, f_write, NULL };
        head_t was;
        g_fd = open(argv[8], O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        const bool kept = g_fd >= 0 && pread(g_fd, &was, sizeof(was), 0) == (ssize_t)sizeof(was) && memcmp(was.magic, h.magic, sizeof(h.magic)) == 0 && memcmp(was.d.object_id, d.object_id, CTL_HASH_LEN) == 0 && was.have > 0;
        if (g_fd < 0) return CL_LOCAL;
        if (kept) d.start_chunk = was.have, d.chunk_size = was.d.chunk_size;
        rc = ctl_bulk_get(&b, cl.c, &cl.s.conn, cl_now().mono, &d, kept ? &was.d : NULL, BULK_OBJECT_MAX, &io);
    }
    if (rc != CTL_OK) {
        fprintf(stderr, "the transfer cannot be started: %d\n", rc);
        return CL_LOCAL;
    }
    const uint64_t t0 = cl_now().mono;
    uint64_t kept = 0;
    bool up = true;
    while (b.result == CTL_BULK_RUNNING && cl_now().mono < cl.end && (up = cl_pump(&cl, cl.end))) {
        ctl_bulk_pump(&b, cl_now().mono);
        const uint64_t have = get && b.started ? ctl_bulk_resume(&b) : 0;
        if (have > kept) {                       /* (written after the chunks that it speaks of) */
            h.d = b.d;
            h.have = kept = have;
            if (pwrite(g_fd, &h, sizeof(h), 0) != (ssize_t)sizeof(h)) return CL_LOCAL;
        }
    }
    const double took = (double)(cl_now().mono - t0) / 1e6;
    const ctl_bulk_result_t r = b.result;
    const uint64_t resume = r == CTL_BULK_RUNNING ? kept : b.resume;
    const ctl_cc_t *const cc = &cl.s.conn.cc;
    printf("%s status=%u start=%llu resume=%llu seconds=%.2f srtt=%llu window=%llu packets=%llu lost=%llu events=%llu\n", R[r], b.status, (unsigned long long)b.d.start_chunk, (unsigned long long)resume, took,
           (unsigned long long)cc->srtt, (unsigned long long)cc->cwnd, (unsigned long long)cl.s.conn.next_pn, (unsigned long long)cc->lost_packets, (unsigned long long)cc->congestion_events);
    if (up && r != CTL_BULK_RUNNING) for (int i = 0; i < 20 && cl.up; i++) cl_pump(&cl, cl_now().mono + 5 * CTL_MSEC);      /* (its last words) */
    ctl_bulk_free(&b);
    cl_close(&cl);
    const bool ok = r == CTL_BULK_COMPLETE && (put || right(&o));
    if (r == CTL_BULK_COMPLETE && !ok) printf("THE CONTENT IS WRONG\n");
    cl_free(&cl);
    return ok ? 0 : 1;
}
