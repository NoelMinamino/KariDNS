/*
 * dns_error_codes.h - the error codes of the server's log: "[Prefix] (code) text" (X-macro list, one code per line; docs/errors.md says what to do).
 *
 *   X (ID, "area.subject[.detail]", "levels", calls, "Prefix ...", "one-line description")
 *
 * levels: the severities of its lines: 'C' critical, 'E' error, 'W' warning.  calls: how many messages in src/ have it (a code that is lost or
 * mistyped at one of its calls changes the number).  Prefix: the prefixes its lines have.
 *
 * Only messages an operator has to act on, or wants to be alerted to, have a code; not every warning has one.  The code is written in the format
 * string of the call, so a grep for it finds the places; tests/check_error_codes.pl compares the calls, this table and docs/errors.md.
 *
 * Rules (as for the codes of karicheck, dns_diag_codes.h, with which they share no name):
 *  - A code names the problem, not the text: one code may have several texts, and a text may change without its code.
 *  - A code is never renamed and never reused for another problem once released.
 *  - A line that says the problem is over has no code.
 *  - ID is the name in capitals with '.' and '-' written as '_'.  One entry per line, in this form.
 */

/* ---- the start ---- */
X (START_CONFIG, "start.config", "E", 15, "Config Startup", "the configuration file cannot be read, has an error, or asks for something this start cannot do")
X (START_BIND, "start.bind", "CE", 7, "Startup Backend Frontend", "an address of listen-on, or a source address of transfers or NOTIFY, cannot be bound")
X (START_CONTROL_SOCKET, "start.control-socket", "E", 4, "Startup", "the control socket cannot be made or given to its group")
X (START_RUNNING, "start.running", "E", 2, "Startup", "another server uses the same PID file or control socket")
X (START_IDENTITY, "start.identity", "E", 5, "Config Broker Frontend Backend", "the user or group to run as is missing, not usable, or could not be changed to")
X (START_DIRECTORY, "start.directory", "E", 8, "Startup", "the PID file cannot be opened, or its directory or that of the control socket is not writable or not safe to use as root")
X (START_SANDBOX, "start.sandbox", "CE", 9, "Backend Sandbox Store DB Plugin dnstap", "Capsicum is not available, or a descriptor or process could not be limited")

/* ---- the configuration and the log ---- */
X (CONF_RELOAD_FAILED, "conf.reload.failed", "E", 4, "Config", "a new configuration was refused; the one before stays in force")
X (CONF_RELOAD_RESTART_NEEDED, "conf.reload.restart-needed", "W", 1, "Config", "a reload changed settings that take effect only after a restart")
X (LOG_OPEN, "log.open", "E", 4, "Logging Startup", "a log file cannot be opened, at a start, a reload or after a rotation, or is not safe to use")

/* ---- the processes ---- */
X (PROC_DIED, "proc.died", "C", 2, "Manager", "a process of the server ended by itself or was killed; the server stops")
X (PROC_CRASHED, "proc.crashed", "CW", 3, "Manager", "a process of the server crashed; the line says where its crash record is, or why there is none")
X (PROC_THREAD_LOST, "proc.thread-lost", "CE", 4, "Backend Frontend", "a worker, a router or the thread for DNS over TLS could no longer wait for its events and gave up")
X (PROC_RESTART_SCHEDULED, "proc.restart.scheduled", "W", 1, "Manager", "restart-on-crash starts the server again after a crash")
X (PROC_RESTART_GAVE_UP, "proc.restart.gave-up", "C", 3, "Manager", "restart-on-crash does not start the server again: it stays down")

/* ---- the zones of the configuration ---- */
X (ZONE_LOAD_FAILED, "zone.load.failed", "E", 2, "Startup Config", "the summary of a start or a reload: some zones did not load")
X (ZONE_LOAD_READ, "zone.load.read", "E", 1, "Zone", "a zone file cannot be read")
X (ZONE_LOAD_PARSE, "zone.load.parse", "E", 9, "Zone", "a zone has an error in its syntax or data")
X (ZONE_LOAD_LIMIT, "zone.load.limit", "E", 3, "Zone", "a zone is over max-records, max-records-per-type, max-types-per-name or max-zone-ttl")
X (ZONE_LOAD_MEMORY, "zone.load.memory", "E", 9, "Zone ZoneLoader", "a zone could not be built, usually for want of memory")
X (ZONE_EXPIRED, "zone.expired", "EW", 4, "Zone", "a secondary zone is past its SOA EXPIRE; the word after secondary-expired: says what happened")
X (CATALOG_BROKEN, "catalog.broken", "E", 5, "Catalog", "a catalog zone breaks a rule of RFC 9432 and is not processed; the member zones stay as they were")

/* ---- the database ---- */
X (DB_SOURCE_FAILED, "db.source.failed", "EW", 2, "DB", "the database cannot be reached or read")
X (DB_STARTING, "db.starting", "W", 1, "DB", "the first load of the database has not ended after a minute")
X (DB_QUERIES_DROPPED, "db.queries.dropped", "W", 3, "DB", "queries got no answer because their zones could not be read from the database in time")
X (DB_ZONE_REJECTED, "db.zone.rejected", "EW", 4, "DB", "a zone of the database is refused")
X (DB_MEMORY, "db.memory", "CEW", 6, "DB", "the database zones do not fit in memory-limit or in the RAM")
X (DB_SIGNER_STUCK, "db.signer.stuck", "W", 2, "DB", "an old signed version of zones of karidns-signer has been served too long: it does not sign them, or they change too fast")
X (DB_LOADER_STOPPED, "db.loader.stopped", "E", 2, "Manager", "the database loader ended with an error or was killed; it is started again")
X (DB_LOADER_UNUSABLE, "db.loader.unusable", "E", 8, "Manager DB", "the database loader cannot be started, or cannot be used by this server")

/* ---- the zone store ---- */
X (STORE_OPEN, "store.open", "CEW", 5, "Startup Store", "the zone store could not be opened: it was made again or is not used, or the start is refused")
X (STORE_NEW, "store.new", "W", 1, "Store", "the zone store was made anew, empty, although secondary zones or a named store directory rely on it")
X (STORE_WRITE, "store.write", "EW", 17, "Store DB", "a write to the zone store, or a delete in it, failed")
X (STORE_FULL, "store.full", "EW", 7, "Store", "the zone store, or the file system it is on, is full or nearly full")
X (STORE_DAMAGED, "store.damaged", "W", 6, "Store", "a stored zone is damaged; it is read from the database or transferred again")
X (STORE_DELETE_GUARD, "store.delete-guard", "E", 1, "Store", "the database suddenly lists far fewer zones; none was deleted")

/* ---- transfers and NOTIFY ---- */
X (XFR_FAILED, "xfr.failed", "EW", 2, "AXFR", "a secondary zone could not be transferred from its primaries")
X (XFR_TSIG, "xfr.tsig", "EW", 7, "AXFR", "an answer of a primary has no valid TSIG, or the primary refused ours")
X (XFR_TLS, "xfr.tls", "W", 3, "AXFR Notify TLS", "TLS keeps a primary or a NOTIFY target from being used, or karidns-tls has not run for a minute")
X (XFR_LIMIT, "xfr.limit", "E", 5, "AXFR", "a transfer was given up: too slow, too many bytes or too many records")
X (NOTIFY_FAILED, "notify.failed", "EW", 11, "Notify Frontend", "a NOTIFY could not be sent or was refused by its receiver")

/* ---- DNS over TLS ---- */
X (TLS_CERT_REFUSED, "tls.cert.refused", "E", 7, "TLS", "the certificate, the key or a setting of a tls statement cannot be used; what was in use stays")
X (TLS_CERT_NONE, "tls.cert.none", "CE", 2, "TLS", "a listener of DNS over TLS has no usable certificate and closes every connection, or a tls statement for primaries and NOTIFY targets cannot be used")
X (TLS_LISTENER_CLOSED, "tls.listener.closed", "C", 1, "TLS", "after a crash an address of listen-on ... tls cannot be opened: the server runs without this listener and tries it again")
X (TLS_OFF, "tls.off", "C", 2, "TLS", "after a crash DNS over TLS, or TLS towards primaries and NOTIFY targets, cannot be set up: the server runs without it until it is restarted")
X (TLS_TRANSFERS_LIMITED, "tls.transfers.limited", "W", 2, "TLS", "the limit on open files leaves room for fewer than 32 zone transfers at the same time over TLS, or for fewer than 48 connections to primaries and NOTIFY targets")
X (TLS_CLIENTS_LIMITED, "tls.clients.limited", "W", 1, "TLS", "the limit on open files allows fewer clients over TLS than tls-clients says: the lower number is in force")
X (TLS_LINK_BROKEN, "tls.link.broken", "E", 2, "TLS", "karidns-tls broke the rules of its link to the server, or stood still; it is stopped and started again")
X (TLS_LINK_LOST, "tls.link.lost", "E", 5, "TLS", "the server could not take its end of the link to a karidns-tls that was started: no DNS over TLS; it is started again and tried anew")
X (TLS_PROXY_STOPPED, "tls.proxy.stopped", "E", 2, "Manager", "karidns-tls ended by itself, was killed or had to be stopped; it is started again")
X (TLS_PROXY_UNUSABLE, "tls.proxy.unusable", "E", 2, "Manager", "karidns-tls cannot be started")

/* ---- the remote control channel ---- */
X (CTRL_ALERT, "ctrl.alert", "C", 1, "CTRL", "an enrollment code was used with a second or a wrong key, or it could not be stored that a peer is out")
X (CTRL_FEED_DOWN, "ctrl.feed.down", "W", 1, "CTRL", "nothing comes from an upstream of a feed that this server takes (replicate); the zones stay until they expire")
X (CTRL_FEED_INCOMPLETE, "ctrl.feed.incomplete", "W", 3, "CTRL", "a feed (publish-feed) has no complete set of zones; the servers that take it keep what they have")
X (CTRL_FEED_REFUSED, "ctrl.feed.refused", "W", 2, "CTRL", "zones of a feed of another server are not taken: a rule of this server is against it, or something else has the name")
X (CTRL_FEED_ROOM, "ctrl.feed.room", "E", 2, "CTRL", "no memory, or more than 1,000,000 zones, for what the feeds of other servers have; their zones stay as they are")
X (CTRL_FEED_SERIAL, "ctrl.feed.serial", "W", 1, "CTRL", "zones of a feed of another server changed without a greater serial, so the secondaries of this server do not see that")
X (CTRL_FEED_UNAVAILABLE, "ctrl.feed.unavailable", "W", 1, "CTRL", "the upstream of a feed names zones that this server serves, and has no version of them any more; they stay until they expire")
X (CTRL_FEED_WRONG, "ctrl.feed.wrong", "W", 1, "CTRL", "what came for a feed of another server is not what its id says; it is not used, and asked for again")
X (CTRL_FLOOD, "ctrl.flood", "W", 2, "CTRL", "the port of the remote control channel is flooded; peers can stay without an answer, DNS goes on")
X (CTRL_LINK_BROKEN, "ctrl.link.broken", "E", 4, "CTRL", "karidns-ctrl or the server broke the rules of the connection between them, or karidns-ctrl stood still; the connection ends and is made again")
X (CTRL_LINK_LOST, "ctrl.link.lost", "E", 1, "CTRL", "the server could not take its end of the connection to a karidns-ctrl that was started; it is started again")
X (CTRL_SELFTEST, "ctrl.selftest", "C", 2, "CTRL", "this OpenSSL cannot do what the remote control channel needs: no remote control")
X (CTRL_SOCKET, "ctrl.socket", "C", 2, "CTRL", "a UDP socket of the remote control channel was connected or lost its address; it is replaced")
X (CTRL_STATE, "ctrl.state", "CE", 8, "CTRL", "a file in the state directory of the remote control channel cannot be used or written")
X (CTRL_STOPPED, "ctrl.stopped", "E", 2, "Manager", "karidns-ctrl or karidns-ctrl-tx ended by itself, was killed or had to be stopped; both are started again")
X (CTRL_UNUSABLE, "ctrl.unusable", "E", 2, "Manager", "the processes of the remote control channel cannot be started")

/* ---- the control channel, program zones, alerts ---- */
X (CTL_AUTH, "ctl.auth", "E", 1, "Control", "a control connection did not authenticate")
X (PROGRAM_START, "program.start", "CE", 6, "Plugin", "the program of a program zone was not started")
X (PROGRAM_ENDED, "program.ended", "CW", 5, "Plugin", "the program of a program zone ended or no longer answers; it is started again")
X (ALERT_RAISED, "alert.raised", "W", 1, "Control", "a limit of an alerts block was passed")
