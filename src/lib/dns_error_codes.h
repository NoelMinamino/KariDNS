/*
 * dns_error_codes.h - the error codes of the server's log: "[Prefix] (code) text" (X-macro list, one code per line; docs/errors.md says what to do).
 *
 *   X (ID, "area.subject[.detail]", "levels", "Prefix ...", "one-line description")
 *
 * levels: the severities of its lines: 'C' critical, 'E' error, 'W' warning, 'D' debug 1.  Prefix: the prefixes its lines have.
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
X (START_BIND, "start.bind", "CE", "Startup Backend Frontend", "an address of listen-on, or a source address of transfers or NOTIFY, cannot be bound")
X (START_CONTROL_SOCKET, "start.control-socket", "E", "Startup", "the control socket cannot be made or given to its group")
X (START_RUNNING, "start.running", "E", "Startup", "another server uses the same PID file or control socket")
X (START_IDENTITY, "start.identity", "E", "Config Broker Frontend Backend", "the user or group to run as is missing, not usable, or could not be changed to")
X (START_DIRECTORY, "start.directory", "E", "Startup", "the directory of the PID file or of the control socket is not writable, or not safe to use as root")
X (START_SANDBOX, "start.sandbox", "CE", "Backend Sandbox Store", "Capsicum is not available, or a descriptor or process could not be limited")

/* ---- the configuration and the log ---- */
X (CONF_RELOAD_FAILED, "conf.reload.failed", "E", "Config", "a new configuration was refused; the one before stays in force")
X (CONF_RELOAD_RESTART_NEEDED, "conf.reload.restart-needed", "W", "Config", "a reload changed settings that take effect only after a restart")
X (LOG_OPEN, "log.open", "E", "Logging Startup", "a log file cannot be opened or is not safe to use")

/* ---- the processes ---- */
X (PROC_DIED, "proc.died", "C", "Manager", "a process of the server ended by itself or was killed; the server stops")
X (PROC_CRASHED, "proc.crashed", "CW", "Manager", "a process of the server crashed; the line says where its crash record is, or why there is none")
X (PROC_THREAD_LOST, "proc.thread-lost", "CE", "Backend Frontend", "a worker or router could no longer wait for its events and gave up")
X (PROC_RESTART_SCHEDULED, "proc.restart.scheduled", "W", "Manager", "restart-on-crash starts the server again after a crash")
X (PROC_RESTART_GAVE_UP, "proc.restart.gave-up", "C", "Manager", "restart-on-crash does not start the server again; it stays down")

/* ---- the zones of the configuration ---- */
X (ZONE_LOAD_FAILED, "zone.load.failed", "E", "Startup Config", "the summary of a start or a reload: some zones did not load")
X (ZONE_LOAD_READ, "zone.load.read", "E", "Zone", "a zone file cannot be read")
X (ZONE_LOAD_PARSE, "zone.load.parse", "E", "Zone", "a zone file has an error in its syntax or data")
X (ZONE_LOAD_LIMIT, "zone.load.limit", "E", "Zone", "a zone is over max-records, max-records-per-type, max-types-per-name or max-zone-ttl")
X (ZONE_LOAD_MEMORY, "zone.load.memory", "E", "Zone ZoneLoader", "a zone could not be built, usually for want of memory")

/* ---- the database ---- */
X (DB_SOURCE_FAILED, "db.source.failed", "EW", "DB", "the database cannot be reached or read")
X (DB_STARTING, "db.starting", "W", "DB", "the first load of the database has not ended after a minute")
X (DB_QUERIES_DROPPED, "db.queries.dropped", "W", "DB", "queries got no answer because their zones could not be read from the database in time")
X (DB_ZONE_REJECTED, "db.zone.rejected", "EW", "DB", "a zone of the database is refused")
X (DB_MEMORY, "db.memory", "CEW", "DB", "the database zones do not fit in memory-limit or in the RAM")
X (DB_LOADER_STOPPED, "db.loader.stopped", "E", "Manager", "the database loader ended with an error or was killed; it is started again")
X (DB_LOADER_UNUSABLE, "db.loader.unusable", "E", "Manager DB", "the database loader cannot be started, or cannot be used by this server")

/* ---- the zone store ---- */
X (STORE_OPEN, "store.open", "CEW", "Startup Store", "the zone store could not be opened: it was made again or is not used, or the start is refused")
X (STORE_WRITE, "store.write", "EW", "Store", "a write to the zone store failed")
X (STORE_FULL, "store.full", "EW", "Store", "the zone store, or the file system it is on, is full or nearly full")
X (STORE_DAMAGED, "store.damaged", "W", "Store", "a stored zone is damaged; it is read from the database or transferred again")
X (STORE_DELETE_GUARD, "store.delete-guard", "E", "Store", "the database suddenly lists far fewer zones; none was deleted")

/* ---- transfers and NOTIFY ---- */
X (XFR_FAILED, "xfr.failed", "EW", "AXFR", "a secondary zone could not be transferred from its primaries")
X (XFR_TSIG, "xfr.tsig", "EW", "AXFR", "an answer of a primary has no valid TSIG, or the primary refused ours")
X (XFR_LIMIT, "xfr.limit", "E", "AXFR", "a transfer was given up: too slow, too many bytes or too many records")
X (NOTIFY_FAILED, "notify.failed", "EW", "Notify", "a NOTIFY could not be sent or was refused by its receiver")

/* ---- the control channel, program zones, alerts ---- */
X (CTL_AUTH, "ctl.auth", "D", "Control", "a control connection did not authenticate")
X (PROGRAM_START, "program.start", "CE", "Plugin", "the program of a program zone was not started")
X (PROGRAM_ENDED, "program.ended", "CW", "Plugin", "the program of a program zone ended or no longer answers; it is started again")
X (ALERT_RAISED, "alert.raised", "W", "Control", "a limit of an alerts block was passed")
