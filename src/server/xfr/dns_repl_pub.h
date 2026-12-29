#ifndef DNS_REPL_PUB_H
#define DNS_REPL_PUB_H

/*
 * dns_repl_pub.h - the zones of the feeds (publish-feed, 0.8 B3) go from the Backend to karidns-ctrl (KCR1, docs/kdctl1-spec.md 14.10).
 *
 * One thread, kd-repl, which exists from the first configuration with a feed on.  It says which zones a feed has and the content id of each (docs/krs1-spec.md), says when that was a
 * whole set, and writes the record stream of a zone when karidns-ctrl wants it.  It makes no descriptor: the two pipe ends come from the manager for every start of karidns-ctrl
 * (dns_ctrl_wire.c), and it waits with poll(2).  What karidns-ctrl sends is taken as hostile.
 *
 * It holds nobody up.  A zone is pinned (zone_version_t.xfr_refs) and read outside the read section, as a transfer does; no lock is held while it computes, reads or writes; and it
 * rests as long as it has worked, so it takes half of a CPU at most, and with few CPUs much less while queries come (dns_cpu_rest.h).  A karidns-ctrl that takes nothing for 30 s loses its connection.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef REPL_STALL_MS                      /* (a unit test has shorter ones) */
#define REPL_STALL_MS 30000                /* no octet was taken: the connection ends */
#define REPL_NEWS_MS 1000                  /* changes are looked at this often: several in a row are one version */
#define REPL_LATE_MS 60000                 /* so long without a whole set: that is said, once for each reason */
#endif

struct repl_db_ops;
/* Where the zones of the database come from (dns_db_repl.h); before the first repl_pub_config() */
void repl_pub_db(const struct repl_db_ops *ops);
/* Before the sandbox, with or without a feed (a reload can bring one): the first use of SHA-384 loads what libcrypto reads from files, and the number of the CPUs is asked for */
void repl_pub_prepare(void);
/* The configuration that is in force, at the start and after every reload: starts the thread when it has the first feed */
void repl_pub_config(void);
/* A reload begins (true) or has ended, whatever became of it.  The control thread */
void repl_pub_reload(bool on);
/* The pipe ends of a new karidns-ctrl.  The thread takes them and closes the old ones; ends that it has not taken yet are closed here.  The control thread; never waits */
void repl_pub_feed(int in, int out);

/* Is what the zones of this view look like now a whole set (docs/karidns.md, "publish-feed")?  This is the only place that decides it, and what a server that takes the feed deletes
 * depends on the answer.  NULL: yes, and *token names the state: a set is whole when the answer was yes with the same token before the first zone was looked at and after the last.
 * Else the reason, for the log: always the same text for the same reason.  Not within a read section */
const char *repl_set_state(const char *view, uint64_t *token);

#endif /* DNS_REPL_PUB_H */
