#ifndef DNS_REPL_SUB_H
#define DNS_REPL_SUB_H

/*
 * dns_repl_sub.h - the zones of the feeds of other servers (replicate, 0.8 B3) come from karidns-ctrl to the Backend (KCA1, docs/kdctl1-spec.md 14.11).
 *
 * One thread, kd-repl-in, which exists from the first configuration with a `replicate` on.  It checks every manifest itself, works out which zones are missing and which have to go, names
 * what it wants, makes the images and installs them.  It makes no descriptor: the two pipe ends come from the manager for every start of karidns-ctrl (dns_ctrl_wire.c).  What
 * karidns-ctrl sends is taken as hostile.
 *
 * It holds nobody up: no lock is held while it reads, computes or writes, and it rests as long as it has worked, so it takes half of a CPU at most, and less while queries come on a server with
 * few of them (dns_cpu_rest.h).  Whatever ends or fails here, the zones that are served stay; whether one goes is decided by repl_fate() (dns_repl_manifest.h) and by nothing else.
 */

#include <stdbool.h>
#include <stddef.h>

struct zone_db_entry_s;

#ifndef REPL_SUB_TICK_MS                   /* (a unit test has shorter ones) */
#define REPL_SUB_TICK_MS 1000              /* a manifest of a feed comes into force this often at most, and what waits for a time is looked at this often */
#define REPL_SUB_AGAIN_MS 1000             /* what could not be had is asked for again after this time, then after twice as long each time ... */
#define REPL_SUB_AGAIN_MAX_MS 60000        /* ... and this at most */
#define REPL_SUB_SAY_MS 60000              /* a line of the log of one kind is written this often at most */
#define REPL_SUB_PASS_MS 60000             /* the stored copies are looked at this often */
#define REPL_SUB_ZONES_MAX 1000000         /* of the server */
#define REPL_SUB_STALE_S 300               /* karictl replstatus: a feed that nobody has confirmed for so long is stale.  FRESH comes every 30 s, and every relay on the way adds as much */
#define REPL_SUB_OFF_S 90                  /* ... and for so long when karidns-ctrl says that nothing comes: it does after 60 s */
#define REPL_SUB_MOVED_MS 2000             /* the clock of the wall was set when it has gone so much further than the monotonic one since the last look, or less far */
#endif

/* Before the sandbox: how many CPUs there are for the rests */
void repl_sub_prepare(void);
/* The configuration that is in force, at the start and after every reload: starts the thread when it has the first `replicate` */
void repl_sub_config(void);
/* A reload begins (true) or has ended, whatever became of it.  The control thread */
void repl_sub_reload(bool on);
/* The pipe ends of a new karidns-ctrl.  The thread takes them and closes the old ones; ends that it has not taken yet are closed here.  The control thread; never waits.
 * Without a thread, because there is no `replicate` or because it could not be started, they stay open and nothing is said on them: karidns-ctrl waits for the HELLO, which a reload can still
 * bring.  An end before the HELLO would tell it that this server never takes zones from others */
void repl_sub_feed(int in, int out);

/* The line of `karictl zonestatus` about the feed that a zone comes from, with its upstream; the octets written, without the end.  The control thread */
size_t repl_sub_zonestatus(const struct zone_db_entry_s *e, char *out, size_t cap);

#endif /* DNS_REPL_SUB_H */
