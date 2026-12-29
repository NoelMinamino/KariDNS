#!/usr/bin/perl
# check_backend_io.pl - the Backend makes no I/O of its own.
#
# The manager makes every descriptor before the Backend is forked and enters capability mode, or hands it over later on a socket pair that was made then.  This check lists the
# calls that make a descriptor, map memory (it may be shared with another process) or name a destination, in every source file that is linked into karidns (SRCS of the Makefile, and the headers they include, whose inline functions run where they are called: the manager, the routers, the connect broker and the
# Backend are one program) and compares them with @allow below: file, function, call, how many times, the process and time it runs in, and why.  A call that is not in the list
# fails, and so does an entry that no call matches any more (or fewer than it says).
#
# A NEW CALL IN CODE THAT THE BACKEND RUNS NEEDS THE EXPLICIT APPROVAL OF THE PROJECT OWNER BEFORE IT IS WRITTEN: that capability mode would allow it is no reason.
# There is no exception.  An entry for the manager, the start or a test needs a reason that a reader can check.
#
# Where a call runs:  start     before the forks, or in the Backend before enter_capsicum_sandbox()
#                     manager   the manager, a router, the connect broker, a child before its exec: not the Backend
#                     given     the Backend: relative to a directory descriptor that was opened at the start (openat() with O_RESOLVE_BENEATH), an accept() on a listener of the
#                               start, a kqueue or a timer, which reach nothing outside the process, or a message on a socket pair of the start
#                     test      only in a test build, or only when a test asks for it
#
# The C library opens files by itself too: time zones (gmtime_r() as well: it loads "UTC" at its first call), the users and groups, the locale, the services, a shared object.  Capability mode ends the process
# for that, and only at the first call, so a test that has made one before the sandbox does not see it.  Those functions are in the list like the others (@libc), with one place more:
#                     warm      the Backend, after tzset() has loaded the time zone before enter_capsicum_sandbox(): localtime_r() and strftime() only (mktime() and what wants another zone load again)
# A time in UTC is written with dns_utc_text() (src/lib/dns_utc_text.h).
#
# Usage: perl tests/check_backend_io.pl [--root DIR] [--list]     (--list: every call found, as "file function call count")
# A file of @backend_only may not name a function of a header of @manager_only: what is "manager" above stays there.
# What it does not see: open, socket, bind and the other plain words where they are no call, and what a macro of another file hides.  Portable: perl 5 only, no modules outside the core.
use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);

my @names = qw(socket socketpair pipe pipe2 connect connectat bind bindat listen accept accept4 open openat fopen freopen opendir fdopendir creat mkstemp mkostemp tmpfile
    sendto sendmsg sendmmsg shm_open memfd_create kqueue kqueuex eventfd timerfd_create timer_create inotify_init inotify_init1 mq_open posix_openpt openpty dup dup2 dup3 fork vfork
    rfork pdfork popen posix_spawn posix_spawnp system syscall __syscall getaddrinfo gethostbyname mmap);

my @libc = qw(gmtime gmtime_r localtime localtime_r localtime_rz mktime mktime_z timegm timelocal ctime ctime_r asctime strftime strftime_l strptime tzset tzalloc setlocale newlocale nl_langinfo iconv_open
    getpwnam getpwnam_r getpwuid getpwuid_r getgrnam getgrnam_r getgrgid getgrgid_r getgrouplist initgroups getservbyname getservbyname_r getservbyport getprotobyname gethostbyaddr getnameinfo res_init res_query dlopen
    openlog catopen ttyname);
push @names, @libc;
my %warm = map { $_ => 1 } qw(localtime_r strftime);

# [file, function, call, count, where, reason]
my @allow = (
    ['src/db/dns_db_stream.c', 'kdb_hotl_file_read', 'open', 1, 'manager', 'the database loader\'s own file; karidns links it and does not call it'],
    ['src/db/dns_db_stream.c', 'kdb_hotl_file_write', 'open', 2, 'manager', 'as kdb_hotl_file_read()'],
    ['src/lib/dns_diag.c', 'dns_diag_code_log', 'open', 1, 'test', 'karicheck-codelog (KARIDNS_DIAG_CODELOG); karidns does not call it'],
    ['src/lib/dns_utils.c', 'exec_file_exec_fd', 'open', 1, 'manager', 'a child between fork and exec'],
    ['src/lib/dns_utils.c', 'exec_file_open_checked', 'open', 1, 'manager', 'the programs the manager starts (loader, plugins, karidns-tls)'],
    ['src/lib/dns_zone_parser.c', 'zone_read_include_file', 'open', 1, 'manager', 'karidns-zone and karicheck; karidns does not call it'],
    ['src/server/core/dns_child_sup.c', 'child_dgram_pair', 'socketpair', 1, 'manager', 'the pairs between the manager and the Backend (before the fork) or a helper program'],
    ['src/server/core/dns_child_sup.c', 'child_exec', 'dup2', 2, 'manager', 'a helper program between fork and exec'],
    ['src/server/core/dns_child_sup.c', 'child_exec', 'open', 1, 'manager', '/dev/null for a helper program'],
    ['src/server/core/dns_child_sup.c', 'child_group_once', 'pipe2', 1, 'start', 'the messages of a helper program that runs for a moment before the server starts'],
    ['src/server/core/dns_child_sup.c', 'child_send_fds', 'sendmsg', 1, 'manager', 'to a helper program, or the Backend\'s part of its start, on a pair of the manager'],
    ['src/server/core/dns_child_sup.c', 'fork_child', 'fork', 1, 'manager', 'a helper program'],
    ['src/server/core/dns_child_sup.c', 'log_pipe', 'pipe2', 1, 'manager', 'the messages of a helper program'],
    ['src/server/core/dns_control.c', 'auxlog_send_router', 'sendmsg', 1, 'given', 'to a router, on the IPC pair of the start'],
    ['src/server/core/dns_control.c', 'control_kq_rebuild', 'kqueue', 1, 'given', 'a kqueue in place of one that failed'],
    ['src/server/core/dns_control.c', 'control_thread_func', 'accept', 1, 'given', 'karictl\'s connections, on the control socket the manager bound'],
    ['src/server/core/dns_control.c', 'control_thread_func', 'kqueue', 1, 'start', 'the control thread\'s kqueue'],
    ['src/server/core/dns_control_ops.c', 'test_crash', 'open', 1, 'test', 'a Capsicum violation on purpose, to end the process (test builds)'],
    ['src/server/core/dns_ctrl_sup.c', 'admin_dir_open', 'open', 1, 'manager', 'the directory of the admin socket of karidns-ctrl; the Backend gets nothing of it'],
    ['src/server/core/dns_ctrl_sup.c', 'admin_open', 'bindat', 1, 'manager', 'the admin socket of karidns-ctrl'],
    ['src/server/core/dns_ctrl_sup.c', 'admin_open', 'connectat', 1, 'manager', 'is a socket that is there already answered by somebody?'],
    ['src/server/core/dns_ctrl_sup.c', 'admin_open', 'listen', 1, 'manager', 'as bindat()'],
    ['src/server/core/dns_ctrl_sup.c', 'admin_open', 'socket', 2, 'manager', 'as bindat() and connectat()'],
    ['src/server/core/dns_ctrl_sup.c', 'h_open', 'pipe2', 1, 'start', 'the Backend\'s word to the manager that it has a new configuration (dns_ctrl_link.h)'],
    ['src/server/core/dns_ctrl_sup.c', 'h_prepare', 'pipe2', 9, 'manager', 'the pipes of karidns-ctrl and karidns-ctrl-tx, new for each start; six of them between karidns-ctrl and the Backend'],
    ['src/server/core/dns_ctrl_sup.c', 'up_open', 'connect', 1, 'manager', 'the UDP sockets to the servers whose feeds are taken: karidns-ctrl gets them; every other process closes them right after its fork'],
    ['src/server/core/dns_ctrl_sup.c', 'udp_open', 'bind', 1, 'manager', 'the UDP sockets of the remote control channel; every other process closes them right after its fork'],
    ['src/server/core/dns_ctrl_sup.c', 'udp_socket', 'socket', 1, 'manager', 'as bind() and connect()'],
    ['src/server/core/dns_crash_record.c', 'crash_record_init', 'mmap', 1, 'start', 'the crash records that all processes share, no file'],
    ['src/server/core/dns_crash_record.c', 'crash_record_write', 'openat', 1, 'manager', 'the crash record, below the directory of the start'],
    ['src/server/core/dns_crash_record.c', 'self_tid', 'syscall', 1, 'given', 'SYS_gettid on Linux: no descriptor'],
    ['src/server/core/dns_dnstap.c', 'dnstap_connect_and_handshake', 'connect', 1, 'start', 'the dnstap collector, once before the sandbox; later the connect broker does it'],
    ['src/server/core/dns_dnstap.c', 'dnstap_connect_and_handshake', 'socket', 1, 'start', 'as connect()'],
    ['src/server/core/dns_fd_guard.h', 'fdg_make', 'syscall', 1, 'given', 'SYS_ktimer_create: a timer that sends the calling thread a signal; no descriptor, no I/O, no destination, open in capability mode'],
    ['src/server/core/dns_fd_guard.h', 'fdg_set', 'syscall', 1, 'given', 'SYS_ktimer_settime: that timer on and off'],
    ['src/server/core/dns_plugin_sup.c', 'child_fd_to', 'dup2', 1, 'manager', 'a plugin between fork and exec'],
    ['src/server/core/dns_plugin_sup.c', 'plug_spawn_process', 'fork', 1, 'manager', 'a plugin of a program zone'],
    ['src/server/core/dns_plugin_sup.c', 'plug_spawn_process', 'pdfork', 1, 'manager', 'a plugin of a program zone'],
    ['src/server/core/dns_plugin_sup.c', 'plug_spawn_process', 'pipe2', 2, 'manager', 'a plugin\'s stdin and stdout'],
    ['src/server/core/dns_plugin_sup.c', 'plug_sup_open_pair', 'pipe2', 1, 'start', 'the Backend\'s requests to the manager'],
    ['src/server/core/dns_plugin_sup.c', 'plug_sup_open_pair', 'socketpair', 1, 'start', 'the pair between the manager and the Backend for the plugins\' descriptors'],
    ['src/server/core/dns_plugin_sup.c', 'plug_sweep_uid', 'fork', 1, 'manager', 'the helper that ends the processes of a plugin\'s user'],
    ['src/server/core/dns_plugin_sup.c', 'send_record', 'sendmsg', 1, 'given', 'on the pair of plug_sup_open_pair()'],
    ['src/server/core/dns_priv_sandbox.c', 'get_or_open_dir_fd', 'dup', 1, 'given', 'a copy of a directory descriptor of the start'],
    ['src/server/core/dns_priv_sandbox.c', 'list_dir_via_dir_cache', 'fdopendir', 1, 'given', 'the listing of a directory of the start'],
    ['src/server/core/dns_priv_sandbox.c', 'list_dir_via_dir_cache', 'openat', 1, 'given', '"." of a directory of the start'],
    ['src/server/core/dns_priv_sandbox.c', 'open_dir_below_root_locked', 'openat', 1, 'given', 'a directory below one of the start (O_RESOLVE_BENEATH, read only)'],
    ['src/server/core/dns_priv_sandbox.c', 'open_dir_by_path', 'open', 3, 'start', 'the directories of the configuration, before the sandbox; not reached in it (its callers look at g_capsicum_enabled)'],
    ['src/server/core/dns_priv_sandbox.c', 'open_dir_by_path', 'openat', 1, 'start', 'as open()'],
    ['src/server/core/dns_priv_sandbox.c', 'open_via_dir_cache', 'openat', 1, 'given', 'a file below a directory of the start (O_RESOLVE_BENEATH)'],
    ['src/server/core/dns_priv_sandbox.c', 'open_via_dir_cache_existing', 'openat', 1, 'given', 'as open_via_dir_cache(), without O_CREAT'],
    ['src/server/core/dns_priv_sandbox.c', 'open_without_dir_cache', 'openat', 1, 'start', 'refused with ENOTCAPABLE in the sandbox'],
    ['src/server/core/dns_restart.c', 'restart_pid_file_drop', 'open', 1, 'manager', 'the PID file at the manager\'s end'],
    ['src/server/core/dns_server_core.c', '-', 'sendmsg&', 1, 'given', 'the pointer of ipc_send_frames(): a worker\'s replies, on its IPC pair'],
    ['src/server/core/dns_server_core.c', '-', 'sendmmsg&', 1, 'given', 'the pointer that sendmmsg_run() calls (a unit test puts its own there)'],
    ['src/server/core/dns_server_core.c', 'broker_send_logstate', 'sendmsg', 1, 'given', 'to the connect broker, on the pair of the start'],
    ['src/server/core/dns_server_core.c', 'control_socket_in_use', 'connect', 1, 'start', 'does another server answer on the control socket?'],
    ['src/server/core/dns_server_core.c', 'control_socket_in_use', 'socket', 1, 'start', 'as connect()'],
    ['src/server/core/dns_server_core.c', 'daemonize', 'dup2', 3, 'start', 'stdin, stdout and stderr to /dev/null'],
    ['src/server/core/dns_server_core.c', 'daemonize', 'fork', 2, 'start', 'into the background'],
    ['src/server/core/dns_server_core.c', 'daemonize', 'open', 1, 'start', '/dev/null'],
    ['src/server/core/dns_server_core.c', 'dir_is_below', 'open', 2, 'start', 'the checks of the log and PID file directories'],
    ['src/server/core/dns_server_core.c', 'dir_is_below', 'openat', 1, 'start', 'as open()'],
    ['src/server/core/dns_server_core.c', 'ensure_priv_dir_safe', 'open', 1, 'start', 'the directory of the PID file and of the control socket'],
    ['src/server/core/dns_server_core.c', 'ipcd_init', 'mmap', 1, 'start', 'the counters that all processes share, no file'],
    ['src/server/core/dns_server_core.c', 'main', 'bind', 1, 'start', 'the control socket'],
    ['src/server/core/dns_server_core.c', 'main', 'bindat', 1, 'start', 'the control socket'],
    ['src/server/core/dns_server_core.c', 'main', 'fork', 2, 'manager', 'the Backend and the routers'],
    ['src/server/core/dns_server_core.c', 'main', 'listen', 1, 'start', 'the control socket'],
    ['src/server/core/dns_server_core.c', 'main', 'open', 5, 'start', 'the working directory, the directories of the PID file, the crash records and the control socket, the PID file'],
    ['src/server/core/dns_server_core.c', 'main', 'openat', 1, 'start', 'the PID file'],
    ['src/server/core/dns_server_core.c', 'main', 'socket', 1, 'start', 'the control socket'],
    ['src/server/core/dns_server_core.c', 'open_notify_only_sockets', 'bind', 1, 'manager', 'router 0 of a server with TLS listeners only: the sockets its NOTIFYs leave from'],
    ['src/server/core/dns_server_core.c', 'open_notify_only_sockets', 'socket', 1, 'manager', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'open_router_udp_sockets_given', 'bind', 1, 'manager', 'a router\'s NOTIFY sockets'],
    ['src/server/core/dns_server_core.c', 'open_router_udp_sockets_given', 'socket', 1, 'manager', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'preflight_listen_ports', 'bind', 1, 'start', 'can the addresses be bound?'],
    ['src/server/core/dns_server_core.c', 'preflight_listen_ports', 'socket', 1, 'start', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'preflight_xfr_sources', 'bind', 1, 'start', 'can the source addresses be bound?'],
    ['src/server/core/dns_server_core.c', 'preflight_xfr_sources', 'socket', 1, 'start', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'prepare_log_dir', 'open', 1, 'start', 'the directories of the log files'],
    ['src/server/core/dns_server_core.c', 'prepare_log_dir', 'openat', 1, 'start', 'as open()'],
    ['src/server/core/dns_server_core.c', 'priv_top_dir_open', 'open', 1, 'start', 'the directory of the PID file or the control socket'],
    ['src/server/core/dns_server_core.c', 'router_kq_rebuild', 'kqueue', 1, 'manager', 'a router\'s kqueue'],
    ['src/server/core/dns_server_core.c', 'run_frontend_router', 'bind', 1, 'manager', 'a router: a NOTIFY from an address it has no socket for'],
    ['src/server/core/dns_server_core.c', 'run_frontend_router', 'kqueue', 1, 'manager', 'a router\'s kqueue'],
    ['src/server/core/dns_server_core.c', 'run_frontend_router', 'sendmsg', 1, 'manager', 'a router sends a NOTIFY'],
    ['src/server/core/dns_server_core.c', 'run_frontend_router', 'sendto', 2, 'manager', 'a router sends a NOTIFY'],
    ['src/server/core/dns_server_core.c', 'run_frontend_router', 'socket', 1, 'manager', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'send_tcp_dns_message', 'sendmsg', 1, 'given', 'on a TCP connection, without a destination'],
    ['src/server/core/dns_server_core.c', 'sendmmsg_run', 'sendmmsg&', 1, 'given', 'the comparison with the pointer'],
    ['src/server/core/dns_server_core.c', 'sendmmsg_run', 'sendto', 1, 'given', 'one message instead of a batch: the workers\' have no address (the IPC pairs), only a router\'s have one'],
    ['src/server/core/dns_server_core.c', 'setup_ipc_tables', 'socketpair', 3, 'start', 'the pairs between the routers and the workers'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'bind', 2, 'manager', 'the connect broker: the source address of a connection'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'connect', 1, 'manager', 'the connect broker: what it is there for'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'fork', 1, 'start', 'the connect broker'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'sendmsg', 2, 'manager', 'the connect broker\'s answers'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'socket', 1, 'manager', 'as connect()'],
    ['src/server/core/dns_server_core.c', 'start_connect_broker', 'socketpair', 1, 'start', 'the pair between the Backend and the connect broker'],
    ['src/server/core/dns_server_core.c', 'tcp_send_try', 'sendmsg', 1, 'given', 'an answer on a TCP connection, without a destination'],
    ['src/server/core/dns_server_core.c', 'udp_listen_socket', 'bind', 1, 'start', 'a UDP listener (the manager\'s, or a router\'s before it gives up its rights)'],
    ['src/server/core/dns_server_core.c', 'udp_listen_socket', 'socket', 1, 'start', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'worker_kq_rebuild', 'kqueue', 2, 'given', 'a kqueue in place of one that failed (the second one in a test build)'],
    ['src/server/core/dns_server_core.c', 'worker_thread_func', 'accept', 1, 'given', 'TCP clients, on the listeners of the start'],
    ['src/server/core/dns_server_core.c', 'worker_thread_func', 'bind', 1, 'start', 'a worker\'s TCP listeners, before the sandbox (main() waits for g_bound_workers)'],
    ['src/server/core/dns_server_core.c', 'worker_thread_func', 'kqueue', 1, 'start', 'a worker\'s kqueue'],
    ['src/server/core/dns_server_core.c', 'worker_thread_func', 'listen', 1, 'start', 'as bind()'],
    ['src/server/core/dns_server_core.c', 'worker_thread_func', 'socket', 1, 'start', 'as bind()'],
    ['src/server/core/dns_tls_link.c', 'tls_accept', 'accept4', 1, 'given', 'DNS-over-TLS clients, on the listeners of the start; the socket takes over their rights'],
    ['src/server/core/dns_tls_link.c', 'tls_link_recv', 'mmap', 1, 'given', 'the memory of the link to karidns-tls: a sealed memfd of the manager, received on the socket pair of the start'],
    ['src/server/core/dns_tls_link.c', 'tls_pass_socket', 'sendmsg', 1, 'given', 'a client\'s socket to karidns-tls, or one that the connect broker opened to a primary or a NOTIFY target, on the channel the manager made; no destination'],
    ['src/server/core/dns_tls_msg.c', 'srv_init', 'kqueue', 1, 'start', 'the kqueue of the thread for DNS over TLS, before the sandbox (main() waits for g_bound_workers)'],
    ['src/server/core/dns_tls_msg.c', 'ways_init', 'kqueue', 1, 'start', 'a kqueue for each channel of a zone transfer over TLS, and for each place towards a primary or a NOTIFY target, made with the one above and kept'],
    ['src/server/core/dns_tls_sup.c', 'h_open', 'mmap', 1, 'start', 'the counters of karidns-tls, for the manager and the Backend'],
    ['src/server/core/dns_tls_sup.c', 'h_open', 'pipe2', 1, 'start', 'the Backend\'s requests to the manager for a reload'],
    ['src/server/core/dns_tls_sup.c', 'h_open', 'shm_open', 1, 'start', 'the counters of karidns-tls'],
    ['src/server/core/dns_tls_sup.c', 'link_make', 'eventfd', 3, 'manager', 'the bells of the link between the Backend and karidns-tls (the third call: one for each transfer channel), new for each start of it'],
    ['src/server/core/dns_tls_sup.c', 'link_make', 'memfd_create', 1, 'manager', 'the memory of that link'],
    ['src/server/core/dns_tls_sup.c', 'listener_open', 'bind', 1, 'start', 'the DNS-over-TLS listeners'],
    ['src/server/core/dns_tls_sup.c', 'listener_open', 'listen', 1, 'start', 'as bind()'],
    ['src/server/core/dns_tls_sup.c', 'listener_open', 'socket', 1, 'start', 'as bind()'],
    ['src/server/core/dns_tls_sup.c', 'profile_open', 'open', 1, 'manager', 'the certificate and key files'],
    ['src/server/core/dns_tls_sup.c', 'system_cas', 'memfd_create', 1, 'manager', 'the CAs of the system, as one file for karidns-tls'],
    ['src/tls/tls_sysca.h', 'tls_sysca_read', 'openat', 1, 'manager', 'the CAs of the system'],
    ['src/tls/tls_sysca.h', 'tls_sysca_read', 'opendir', 1, 'manager', 'the CAs of the system'],
    ['src/server/dbsync/dns_db_ingest.c', 'db_ingest_start', 'kqueue', 3, 'start', 'the kqueues of the ingest threads'],
    ['src/server/dbsync/dns_db_ingest.c', 'ing_kq_rebuild', 'kqueue', 1, 'given', 'a kqueue in place of one that failed'],
    ['src/server/dbsync/dns_db_recon.c', 'db_recon_thread_start', 'kqueue', 1, 'start', 'the reconcile thread\'s kqueue'],
    ['src/server/dbsync/dns_db_supervisor.c', 'child_exec', 'dup2', 5, 'manager', 'the loader between fork and exec'],
    ['src/server/dbsync/dns_db_supervisor.c', 'child_exec', 'open', 1, 'manager', '/dev/null for the loader'],
    ['src/server/dbsync/dns_db_supervisor.c', 'db_sup_open_pairs', 'socketpair', 2, 'start', 'the pairs between the loader, the manager and the Backend'],
    ['src/server/dbsync/dns_db_supervisor.c', 'db_sup_spawn', 'fork', 1, 'manager', 'the loader'],
    ['src/server/dbsync/dns_db_supervisor.c', 'db_sup_spawn', 'pipe2', 1, 'manager', 'the loader\'s messages'],
    ['src/server/dbsync/dns_db_supervisor.c', 'db_sup_spawn', 'socketpair', 1, 'manager', 'a new stream pair for a new loader; the Backend receives its end on the control pair'],
    ['src/server/dbsync/dns_db_supervisor.c', 'fetch_pair', 'socketpair', 1, 'manager', 'as db_sup_spawn()'],
    ['src/server/dbsync/dns_db_supervisor.c', 'send_fds', 'sendmsg', 1, 'manager', 'the Backend\'s ends, on the control pair'],
    ['src/server/store/dns_db_store.c', 'db_store_default_prepare', 'open', 1, 'start', 'the parent of the default store directory'],
    ['src/server/store/dns_db_store.c', 'store_start', 'kqueue', 1, 'start', 'the store thread\'s kqueue'],
    ['src/server/store/dns_db_store.c', 'frontend_open_path', 'open', 1, 'start', 'the store directory'],
    ['src/server/store/dns_db_store.c', 'lock_file_open', 'openat', 2, 'start', 'the lock file in it'],
    ['src/server/store/dns_db_store.c', 'set_load', 'openat', 1, 'start', 'settings.dat in it'],
    ['src/server/store/dns_store.c', 'dbloom_new', 'mmap', 1, 'given', 'private memory, no file'],
    ['src/server/store/dns_store.c', 'dmem_new', 'mmap', 1, 'given', 'private memory, no file'],
    ['src/server/store/dns_store.c', 'err_ring_open', 'mmap', 1, 'given', 'a file of the store, opened by st_openat()'],
    ['src/server/store/dns_store.c', 'fb_begin', 'mmap', 1, 'given', 'private memory, no file'],
    ['src/server/store/dns_store.c', 'files_of_creation', 'fdopendir', 1, 'start', 'the listing of the store directory: was anything ever in it?'],
    ['src/server/store/dns_store.c', 'files_of_creation', 'openat', 1, 'start', '"." of the store directory'],
    ['src/server/store/dns_store.c', 'ixgen_map', 'mmap', 1, 'given', 'a file of the store, or private memory'],
    ['src/server/store/dns_store.c', 'journal_replay', 'mmap', 1, 'given', 'a file of the store, a private copy'],
    ['src/server/store/dns_store.c', 'mtab_map_tail', 'mmap', 1, 'given', 'a file of the store, or private memory'],
    ['src/server/store/dns_store.c', 'mtab_open', 'mmap', 1, 'given', 'reserved address space, no file'],
    ['src/server/store/dns_store.c', 'rel_run', 'mmap', 2, 'given', 'a file of the store, or private memory'],
    ['src/server/store/dns_store.c', 'rw_end', 'mmap', 1, 'given', 'a file of the store, read only'],
    ['src/server/store/dns_store.c', 'seg_wrap', 'mmap', 1, 'given', 'a file of the store, read only'],
    ['src/server/store/dns_store.c', 'st_openat', 'openat', 1, 'given', 'the files of the store, below its directory of the start (O_RESOLVE_BENEATH)'],
    ['src/server/store/dns_store.c', 'st_random', 'open', 1, 'start', '/dev/urandom where there is no arc4random_buf(); not on FreeBSD'],
    ['src/server/store/dns_store.c', 'store_open', 'mmap', 1, 'start', 'private memory, no file'],
    ['src/server/store/dns_store.c', 'store_quarantine', 'fdopendir', 1, 'start', 'the listing of the store directory'],
    ['src/server/store/dns_store.c', 'store_quarantine', 'openat', 1, 'start', '"." of the store directory'],
    # what the C library opens by itself (@libc)
    ['src/config/dns_config_parser.c', 'control_resolve_group', 'getgrnam_r', 1, 'start', 'control-channel allow-group; not in capability mode: a reload uses the group of the start again (g_capsicum_enabled)'],
    ['src/lib/dns_utils.c', 'identity_names_root', 'getgrnam_r', 1, 'start', 'the user and the group to run as, before the sandbox and in the manager'],
    ['src/lib/dns_utils.c', 'identity_names_root', 'getpwnam_r', 1, 'start', 'the user and the group to run as, before the sandbox and in the manager'],
    ['src/server/core/dns_crash_record.c', 'crec_format', 'gmtime_r', 1, 'manager', 'the text of a crash record: the manager writes it (save_crash_record())'],
    ['src/server/core/dns_crash_record.c', 'crec_format', 'strftime', 1, 'manager', 'the text of a crash record: the manager writes it (save_crash_record())'],
    ['src/server/core/dns_ctrl_sup.c', 'ident', 'getpwnam', 1, 'manager', 'the users of the remote control programs'],
    ['src/server/core/dns_log.c', 'klog_time_prefix', 'localtime_r', 2, 'warm', 'the time of a log line'],
    ['src/server/core/dns_log.c', 'klog_time_prefix', 'strftime', 2, 'warm', 'the time of a log line'],
    ['src/server/core/dns_log.c', 'klog_write_file', 'localtime_r', 1, 'warm', 'the day of a log file'],
    ['src/server/core/dns_priv_sandbox.c', 'enter_capsicum_sandbox', 'catopen', 1, 'start', 'just before cap_enter(): it loads what the C library wants for its messages'],
    ['src/server/core/dns_priv_sandbox.c', 'lookup_group_id', 'getgrnam_r', 1, 'start', 'the group to run as, before the sandbox and in the manager'],
    ['src/server/core/dns_priv_sandbox.c', 'lookup_user_ids', 'getpwnam_r', 1, 'start', 'the user to run as, before the sandbox and in the manager'],
    ['src/server/core/dns_server_core.c', 'log_open_channels', 'localtime_r', 1, 'warm', 'the day of a log file; at a reload too'],
    ['src/server/core/dns_server_core.c', 'main', 'openlog', 1, 'start', 'the system log, opened at once (LOG_NDELAY)'],
    ['src/server/core/dns_server_core.c', 'main', 'tzset', 2, 'start', 'it loads the time zone for what is "warm" here'],
    ['src/server/store/dns_store.c', 'store_open', 'gmtime_r', 1, 'start', 'a log line of the open: db_store_start() is before the sandbox'],
    ['src/server/store/dns_store.c', 'store_open', 'strftime', 1, 'start', 'a log line of the open: db_store_start() is before the sandbox'],
    ['src/server/xfr/dns_dynamic_update.c', 'update_next_serial', 'localtime_r', 1, 'warm', 'the day of a serial number (serial-update-method date)'],
);

# files that only the Backend runs, and headers whose functions only the manager calls (the calls in them are "manager" above)
my @backend_only = qw(src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/server/core/dns_tls_peer.c src/server/core/dns_tls_link.c src/server/core/dns_tls_msg.c src/server/core/dns_msg_serve.h src/server/core/dns_ctrl_wire.c src/server/core/dns_ctrl_enc.c src/server/xfr/dns_repl_pub.c src/server/xfr/dns_repl_sub.c src/server/dbsync/dns_db_repl.c);
my @manager_only = qw(src/server/core/dns_ctrl_sup.h src/server/core/dns_tls_sup.h src/server/core/dns_child_sup.h);

my ($root, $list);
while (@ARGV) {
    my $a = shift @ARGV;
    if ($a eq '--root') { $root = shift @ARGV; defined $root or die "--root needs a directory\n"; }
    elsif ($a eq '--list') { $list = 1; }
    elsif ($a eq '-h' || $a eq '--help') { print "Usage: $0 [--root DIR] [--list]\n"; exit 0; }
    else { die "unknown argument: $a\n"; }
}
$root = abs_path(File::Spec->catdir(dirname($0), File::Spec->updir)) unless defined $root;

sub slurp {
    my ($f) = @_;
    open my $h, '<', "$root/$f" or die "$root/$f: $!\n";
    local $/;
    my $t = <$h>;
    close $h;
    $t =~ s/\r//g;
    return $t;
}

# the sources of karidns: SRCS of the Makefile, with $(NAME) expanded
my %var;
{
    my $text = slurp('Makefile');
    $text =~ s/\\\n[ \t]*/ /g;
    for (split /\n/, $text) {
        next unless /^([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|\?=|:=|=)\s*(.*)$/;
        $var{$1} = $2 eq '+=' && defined $var{$1} ? "$var{$1} $3" : $3;
    }
}
my $srcs = $var{SRCS} // die "the Makefile has no SRCS\n";
for (1 .. 20) { last unless $srcs =~ s/\$\((\w+)\)/$var{$1} \/\/ ''/ge; }
my %seen;
my @files = grep { /\.c$/ && !$seen{$_}++ } split ' ', $srcs;
@files > 20 or die "SRCS of the Makefile names only " . scalar(@files) . " sources\n";
# the headers they include, found by their name below src/ (each name is there once)
{
    my %h;
    for my $dir (glob("$root/src/* $root/src/*/*")) { next unless -d $dir; for my $p (glob("$dir/*.h")) { (my $r = $p) =~ s{^\Q$root\E/}{}; (my $b = $r) =~ s{.*/}{}; $h{$b} = $r; } }
    for (my $i = 0; $i < @files; $i++) {
        my $t = slurp($files[$i]);
        while ($t =~ /^\s*#\s*include\s+"(?:[^"]*\/)?([^"\/]+\.h)"/mg) { push @files, $h{$1} if $h{$1} && !$seen{$h{$1}}++; }
    }
}

my $re = join '|', sort { length $b <=> length $a } @names;
# names that are no word of anything else are also found where no call is made (a pointer to the function), and listed with a '&' behind them
my $ref = join '|', qw(socketpair pipe2 connectat bindat accept4 openat sendto sendmsg sendmmsg shm_open memfd_create kqueue eventfd);
my (%found, %line);        # "file function call" => count, lines
for my $f (@files) {
    my $t = slurp($f);
    # comments, strings and characters away, the lines kept
    $t =~ s{(/\*.*?\*/)|(//[^\n]*)|("(?:\\.|[^"\\])*")|('(?:\\.|[^'\\])*')}{ my $m = $&; my $nl = ($m =~ tr/\n//); (defined $3 ? '""' : defined $4 ? '0' : ' ') . ("\n" x $nl) }gse;
    my ($depth, $fn, $head, $ln, @if) = (0, '', '', 0);
    my $cont = 0;
    for my $l (split /\n/, $t, -1) {
        $ln++;
        if ($cont || $l =~ /^\s*#/) {
            if (!$cont) {
                if    ($l =~ /^\s*#\s*if/)          { push @if, $depth; }
                elsif ($l =~ /^\s*#\s*(?:else|elif)/) { $depth = $if[-1] if @if; }      # (both branches open the same block)
                elsif ($l =~ /^\s*#\s*endif/)       { pop @if; }
            }
            if ($l =~ /\b($re)\s*\(/ && $l =~ /define/) { $found{"$f #define $1"}++; push @{ $line{"$f #define $1"} }, $ln; }
            $cont = $l =~ /\\\s*$/;
            next;
        }
        while ($l =~ /([{};])|(?<![\w.])(?<!->)\b($re)\s*\((?!\s*\*)|(?<![\w.])(?<!->)\b($ref)\b|(\w+\s*\()|([^{};\w]+|\w+)/g) {
            if (defined $1) {
                if ($1 eq '{') {
                    if ($depth == 0) { $fn = $head =~ /(\w+)\s*\(/ ? $1 : ''; $fn = $1 if $fn eq '__attribute__' && $head =~ /\)\)\s*.*?(\w+)\s*\(/; }
                    $depth++;
                } elsif ($1 eq '}') {
                    $depth-- if $depth > 0;
                    if ($depth == 0) { ($fn, $head) = ('', ''); }
                } elsif ($depth == 0) { $head = ''; }
            } elsif (defined $2) {
                my $c = $2;
                if ($depth == 0) { $head .= "$c("; next; }
                my $k = "$f " . ($fn eq '' ? '-' : $fn) . " $c";
                $found{$k}++;
                push @{ $line{$k} }, $ln;
            } elsif (defined $3) {
                my $k = "$f " . ($fn eq '' ? '-' : $fn) . " $3&";
                $found{$k}++;
                push @{ $line{$k} }, $ln;
            } elsif ($depth == 0) { $head .= defined $4 ? $4 : $5; }
        }
        $head .= ' ' if $depth == 0;
    }
    die "$f: the braces do not match (depth $depth at the end)\n" if $depth != 0;
}
if ($list) {
    print "$_ $found{$_}\n" for sort keys %found;
    exit 0;
}

my %ok;
my @fail;
{
    my %theirs;
    for my $h (@manager_only) {
        my $t = slurp($h);
        $t =~ s{/\*.*?\*/}{ }gs;
        my $n = 0;
        while ($t =~ /^\w[\w \t]*?[ \t*](\w+)\([^;{]*;/mg) { $theirs{$1} = $h; $n++; }
        push @fail, "$h: no function found in it" unless $n;
    }
    for my $f (grep { -f "$root/$_" } @backend_only) {
        my $t = slurp($f);
        $t =~ s{/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"}{ "\n" x ($& =~ tr/\n//) }gse;
        my $ln = 0;
        for my $l (split /\n/, $t, -1) {
            $ln++;
            for my $w ($l =~ /\b(\w+)\b/g) { push @fail, "$f:$ln: names $w() of $theirs{$w}: the Backend runs this file, and that function is the manager's" if $theirs{$w}; }
        }
    }
}
my %where;
for my $e (@allow) {
    my ($f, $fn, $c, $n, $w, $why) = @$e;
    my $k = "$f $fn $c";
    push @fail, "two entries for $k" if exists $ok{$k};
    push @fail, "$k: the entry has no reason, or no place of start, manager, given, test, warm" unless $why && $w =~ /^(?:start|manager|given|test|warm)$/;
    push @fail, "$k: \"warm\" is for localtime_r and strftime" if $w eq 'warm' && !$warm{$c};
    $ok{$k} = $n;
    $where{$w} += $n;
}
for my $k (sort keys %found) {
    my $n = $ok{$k} // 0;
    next if $found{$k} == $n;
    my ($f, $fn, $c) = split / /, $k;
    if ($found{$k} > $n && grep { $_ eq $c } @libc) {
        push @fail, "$f:" . join(',', @{ $line{$k} }) . ": $fn() uses $c $found{$k} time(s), the list has $n: this function of the C library opens files, at its first call or at any, and capability mode ends the process for that.  "
            . "A time in UTC: dns_utc_text(); before the sandbox or in the manager: add an entry with the reason (tests/check_backend_io.pl)";
    } elsif ($found{$k} > $n) {
        push @fail, "$f:" . join(',', @{ $line{$k} }) . ": $fn() uses $c $found{$k} time(s), the list has $n: the Backend makes no I/O of its own.  New I/O, or a new call that makes a descriptor, in code that the Backend runs needs the explicit "
            . "approval of the project owner BEFORE it is written; for the manager, the start or a test add an entry with the reason (tests/check_backend_io.pl)";
    } else { push @fail, "$f: $fn() uses $c $found{$k} time(s), the list has $n: correct the entry"; }
}
for my $k (sort keys %ok) { push @fail, "the entry \"$k\" matches no call any more: remove it" unless $found{$k}; }
if (@fail) {
    print "check_backend_io: FAIL (", scalar(@fail), ")\n";
    print "  $_\n" for @fail;
    exit 1;
}
my $calls = 0;
$calls += $_ for values %found;
print "check_backend_io: OK (", scalar(@files), " sources, $calls calls in ", scalar(@allow), " entries: ", join(', ', map { "$where{$_} $_" } sort keys %where), ")\n";
exit 0;
