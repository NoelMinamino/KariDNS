# Makefile for karidns & dag (FreeBSD, Linux, macOS)

# ./configure writes config.mk (docs/building.md): the compiler, the flags, the libraries it found, DB_DRIVERS.  Each system probe below is a
# NAME_PROBE != command (BSD make and GNU make 4) and NAME ?= $(NAME_PROBE), so that a build without configure behaves as it always did, and
# with config.mk the probe results are not used: GNU make 3.81 (macOS) has no `!=` and needs config.mk.  A line of config.mk is overridden by
# the command line (make DB_DRIVERS=...).  The DBLOADER_DRV_* and DBSQ_* lines further down are derived from DB_DRIVERS by `!=`
# and are not in config.mk, so that a DB_DRIVERS on the command line is honoured.
-include config.mk

# OS-specific flags
DARWIN_CFLAGS_PROBE != [ "`uname -s 2>/dev/null`" = "Darwin" ] && echo "-I`brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || echo /usr/local/opt/openssl`/include" || echo "-I/usr/local/include"
DARWIN_CFLAGS ?= $(DARWIN_CFLAGS_PROBE)
DARWIN_LDFLAGS_PROBE != [ "`uname -s 2>/dev/null`" = "Darwin" ] && echo "-L`brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null || echo /usr/local/opt/openssl`/lib" || echo "-L/usr/local/lib"
DARWIN_LDFLAGS ?= $(DARWIN_LDFLAGS_PROBE)

# Hardening LDFLAGS (macOS & Windows ld do not support ELF -z options)
HARDEN_LDFLAGS_PROBE != case "`uname -s 2>/dev/null`" in Darwin) echo "-pie" ;; MINGW*|MSYS*|CYGWIN*) echo "" ;; *) echo "-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack" ;; esac
HARDEN_LDFLAGS ?= $(HARDEN_LDFLAGS_PROBE)

# libidn2 detection (portable for BSD make & GNU make)
# MinGW links dag statically (WIN_LDFLAGS): libidn2.a needs the libraries of pkg-config --static (libunistring, iconv)
PKGC_STATIC != case "`uname -s 2>/dev/null`" in MINGW*|MSYS*|CYGWIN*) echo "--static" ;; *) echo "" ;; esac
IDN_CFLAGS_PROBE != (pkg-config --exists libidn2 2>/dev/null && echo "-DHAVE_LIBIDN2 `pkg-config $(PKGC_STATIC) --cflags libidn2 2>/dev/null`") || (pkg info -e libidn2 >/dev/null 2>&1 && echo "-DHAVE_LIBIDN2") || ([ -f /usr/include/idn2.h ] || [ -f /usr/local/include/idn2.h ] && echo "-DHAVE_LIBIDN2") || true
IDN_CFLAGS ?= $(IDN_CFLAGS_PROBE)
IDN_LDFLAGS_PROBE != [ -z "$(IDN_CFLAGS)" ] || (pkg-config $(PKGC_STATIC) --libs libidn2 2>/dev/null || (pkg info -e libidn2 >/dev/null 2>&1 && echo "-L/usr/local/lib -lidn2") || ([ -f /usr/lib/libidn2.so ] || [ -f /usr/local/lib/libidn2.so ] || [ -f /usr/lib64/libidn2.so ] && echo "-lidn2")) || true
IDN_LDFLAGS ?= $(IDN_LDFLAGS_PROBE)

# Windows / MinGW detection (static single-binary build)
WIN_LDFLAGS_PROBE != case "`uname -s 2>/dev/null`" in MINGW*|MSYS*|CYGWIN*) echo "-static -lws2_32 -liphlpapi -lcrypt32 -lbcrypt -lshell32" ;; *) echo "" ;; esac
WIN_LDFLAGS ?= $(WIN_LDFLAGS_PROBE)

# Homebrew & standard paths for macOS (Apple Silicon /opt/homebrew & Intel /usr/local) and BSD; a plain assignment on purpose:
# macOS make is GNU make 3.81, which has no `!=` (the paths that do not exist elsewhere are harmless)
BREW_CFLAGS  = -I/opt/homebrew/opt/openssl@3/include -I/usr/local/opt/openssl@3/include -I/opt/homebrew/include -I/usr/local/include
BREW_LDFLAGS = -L/opt/homebrew/opt/openssl@3/lib -L/usr/local/opt/openssl@3/lib -L/opt/homebrew/lib -L/usr/local/lib

# Version definition: the file VERSION is the one source of the release number (docs/RELEASING.md).  `make VERSION=x.y.z` still
# overrides it for one build; `make set-version V=x.y.z` changes it and the files that cannot read it (package.json, the GUI).
VERSION_FILE_PROBE != { tr -d ' \r\n' < VERSION; } 2>/dev/null || echo dev
VERSION_FILE ?= $(VERSION_FILE_PROBE)
VERSION ?= $(VERSION_FILE)
# every compile line passes it (the release flags, the unit tests, ASan, TSan, fuzzing, coverage): a build without it says "dev"
VERSION_DEF = -DKARIDNS_VERSION=\"$(VERSION)\"

CC ?= cc
# the sources live in src/<layer>/ and tools/<dir>/: every compile line passes it, and an include is a bare "dns_x.h" (tools/common is what the tools share)
SRC_INC_FLAGS = -Isrc/lib -Isrc/ctl -Isrc/ctrld -Isrc/tls -Isrc/config -Isrc/zone -Isrc/db -Isrc/zoneio -Isrc/server/core -Isrc/server/query -Isrc/server/xfr -Isrc/server/store -Isrc/server/dbsync -Itools/common
# CPU tuning. -march=native suits binaries built and run on the same machine;
# distributable packages must be built with MARCH_FLAGS= (baseline ISA), or they
# die with SIGILL on CPUs lacking the build host's extensions (e.g. AVX-512).
MARCH_FLAGS ?= -march=native
# Every function begins on a cache line.  A query runs through 300 lines of code, most of what the first instruction cache holds, and the kernel takes it over between two queries: how the functions lay on
# their lines made more difference than the changes of a release, and any change moved them all.
ALIGN_FLAGS ?= -falign-functions=64
CFLAGS += -O3 -flto $(ALIGN_FLAGS) $(MARCH_FLAGS) -Wall -Wextra -std=c11 -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fPIE $(VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(IDN_CFLAGS) $(SRC_INC_FLAGS)
LDFLAGS += -flto -pthread -lm $(BREW_LDFLAGS) $(DARWIN_LDFLAGS) $(HARDEN_LDFLAGS)


# --- Source groups ---------------------------------------------------------------------------------------------------------
# The sets of sources that several programs, tests and fuzzers link; a list below names a group instead of repeating its files.  The order
# of a group is the link order of everything that uses it.  BSD make and GNU make 3.81 alike: plain `=`, nothing else.
# the wire format; dns_wire.c and dns_tsig.c need the DNSSEC key code (key tag, SIG(0)); dns_json.c (the JSON strings of every tool) is here because all that link dns_diag.c link this group
WIRE_SRCS = src/lib/dns_wire.c src/lib/dns_tsig.c src/lib/dns_dnssec_key.c src/lib/dns_dnssec_alg.c src/lib/dns_json.c
# the portable core that dag, dnsqps and the small fuzzers link
DNS_LIB_SRCS = $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_zone_parser.c src/lib/dns_cidr.c
# the zone parsers and what they need
ZONE_WIRE_SRCS = src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c
# the configuration parser and what it needs
CONF_SRCS = src/config/dns_config_parser.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c
# the same set, zone parsers first
CONF_ZFIRST_SRCS = src/config/dns_config_parser.c src/lib/dns_diag.c $(ZONE_WIRE_SRCS)
# KRS1, the canonical record stream of a zone and its content id (docs/krs1-spec.md)
KRS_SRCS = src/zone/dns_zone_krs.c src/zone/dns_zone_krs_image.c src/config/dns_zone_settings.c
# the zones of the feeds of other servers (replicate), in the Backend
REPL_SUB_DEP_SRCS = src/server/xfr/dns_repl_manifest.c src/zone/dns_zone_krs_build.c src/lib/dns_krm.c src/ctl/ctl_kca.c
REPL_SUB_SRCS = src/server/xfr/dns_repl_sub.c $(REPL_SUB_DEP_SRCS)
# what karicheck adds to the configuration parser
CHECK_SRCS = src/zone/dns_zone_lint.c src/zone/dns_zone_canon.c src/db/dns_db_checkproto.c src/lib/dns_mem_advice.c src/tls/tls_ctx.c src/zone/dns_zone_image.c $(KRS_SRCS)
# the objects of karicheck, in their link order
KARICHECK_LIB_SRCS = src/config/dns_config_parser.c $(ZONE_WIRE_SRCS) $(CHECK_SRCS) src/lib/dns_diag.c
RESP_CONF_SRCS = $(WIRE_SRCS) src/server/query/dns_edns_resp.c src/lib/dns_utils.c src/lib/dns_log_front.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c
RCU_SRCS = src/server/core/dns_snapshot_rcu.c src/server/core/dns_epoch_rcu.c
QUERY_ENGINE_SRCS = src/server/query/dns_query_engine.c src/server/core/dns_plugin_sup.c src/server/core/dns_plugin_msg.c src/server/query/dns_alias.c src/server/query/dns_cookie_client.c src/lib/dns_cookie_wire.c
UPDATE_SRCS = src/server/xfr/dns_dynamic_update.c src/server/xfr/dns_notify.c src/server/xfr/dns_update_apply.c
SERVER_EXT_SRCS = src/server/xfr/dns_catalog_zone.c src/server/core/dns_dnstap.c src/server/query/dns_edns_ecs.c
# the query engine with the policies it calls
QE_POLICY_SRCS = $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c $(SERVER_EXT_SRCS) $(UPDATE_SRCS)
# what parse_xfr_packet() and the engine behind it link
# what dns_peer.c needs for a peer with `tls`, where a list does not have it from SERVER_STATE_SRCS
PEER_LINK_SRCS = src/server/core/dns_tls_peer.c src/server/core/dns_tls_link.c src/tls/tls_ring.c src/tls/tls_msg.c
PDNS_XFR_DEPS = src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) $(RESP_CONF_SRCS) $(RCU_SRCS) $(QE_POLICY_SRCS) src/zone/dns_zone_image.c
# the same, snapshot first
ENGINE_SNAPSHOT_SRCS = $(RCU_SRCS) $(RESP_CONF_SRCS) $(QE_POLICY_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c src/zone/dns_zone_image.c
# the same, sandbox first
ENGINE_SANDBOX_SRCS = src/server/core/dns_priv_sandbox.c $(RCU_SRCS) $(RESP_CONF_SRCS) $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c $(SERVER_EXT_SRCS) $(UPDATE_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c
# the query engine tests
ENGINE_TEST_SRCS = $(QUERY_ENGINE_SRCS) $(RCU_SRCS) $(WIRE_SRCS) src/server/query/dns_edns_resp.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/lib/dns_utils.c src/lib/dns_log_front.c src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c $(SERVER_EXT_SRCS) $(UPDATE_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c
# the server core: control, logs, database sync, zone store
SERVER_STATE_SRCS = src/server/core/dns_control.c src/server/xfr/dns_repl_pub.c $(REPL_SUB_SRCS) src/server/dbsync/dns_db_repl.c $(KRS_SRCS) src/zone/dns_zone_krs_diff.c src/zone/dns_zone_canon.c src/server/core/dns_control_ops.c src/server/core/dns_child_log.c src/server/core/dns_child_sup.c src/server/core/dns_tls_link.c src/server/core/dns_tls_sup.c src/server/core/dns_ctrl_sup.c src/server/core/dns_ctrl_wire.c src/server/core/dns_ctrl_enc.c $(CTL_TXREC_SRCS) $(CTL_KCW_SRCS) src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/server/core/dns_tls_peer.c src/server/core/dns_tls_msg.c src/tls/tls_msg.c src/tls/tls_ring.c src/server/core/dns_crash_record.c src/server/core/dns_restart.c src/server/core/dns_log.c src/server/core/dns_log_state.c src/db/dns_db_stream.c src/server/dbsync/dns_db_ingest.c src/server/dbsync/dns_db_recon.c src/server/store/dns_db_store.c src/server/store/dns_xfr_store.c src/server/store/dns_xfr_state.c src/server/core/dns_park.c src/lib/dns_mem_advice.c src/server/store/dns_store_status.c src/server/store/dns_store.c src/server/dbsync/dns_db_install.c src/server/core/dns_update_queue.c
# the server below it: queries, transfers, snapshots, libraries
SERVER_ENGINE_SRCS = $(SERVER_EXT_SRCS) src/server/query/dns_rrl.c src/config/dns_tsig_acl.c src/server/core/dns_priv_sandbox.c $(UPDATE_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(QUERY_ENGINE_SRCS) $(RCU_SRCS) $(WIRE_SRCS) src/server/query/dns_edns_resp.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c
# karidns without dns_server_core.c (its main())
SERVER_LIB_SRCS = $(SERVER_STATE_SRCS) src/server/dbsync/dns_db_supervisor.c $(SERVER_ENGINE_SRCS)
# DNS_LIB_SRCS and the configuration parser, for the dag tests
DAG_TEST_LIB_SRCS = $(DNS_LIB_SRCS) src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_tinydns_parser.c src/config/dns_tsig_acl.c
# dag --replay
DAG_REPLAY_SRCS = tools/common/dq_plat.c tools/common/dq_close.c tools/dag/dag_replay.c tools/dag/dag_plus_opts.c tools/common/dnstap_decode.c tools/dag/dag_http.c tools/dag/dag_tls.c tools/dag/dag_send.c tools/dag/dag_xfr_scan.c
# the PowerDNS-schema reader and the loader stream
PDNS_DB_SRCS = src/db/dns_pdns_reader.c src/db/dns_presigned.c src/db/dns_db_stream.c

# KDCTL/1, the control channel protocol (docs/kdctl1-spec.md): no process, no socket.  The tests of the state machines include ctl_keys.c themselves
# (tests/ctl_fake_pq.h) and link the rest.
CTL_NOKEYS_SRCS = src/ctl/ctl_wire.c src/ctl/ctl_ops.c src/ctl/ctl_selftest.c src/ctl/ctl_budget.c src/ctl/ctl_reasm.c src/ctl/ctl_replay.c src/ctl/ctl_hs.c src/ctl/ctl_session.c src/ctl/ctl_stream.c src/ctl/ctl_cc.c src/ctl/ctl_rpc.c src/ctl/ctl_bulk.c
CTL_SRCS = src/ctl/ctl_keys.c $(CTL_NOKEYS_SRCS)
# what karidns-ctrl-tx links of it, and the manager: no crypto library
CTL_TXREC_SRCS = src/ctl/ctl_txrec.c src/ctl/ctl_budget.c src/ctl/ctl_wire.c
# the connection between karidns-ctrl and the Backend, without a crypto library either
CTL_KCW_SRCS = src/ctl/ctl_kcw.c src/ctl/ctl_kcr.c src/ctl/ctl_ops.c

TARGET = karidns
SRCS = src/server/core/dns_server_core.c $(SERVER_LIB_SRCS)
OBJS = $(SRCS:.c=.o)

# karidns-ctrl-tx (0.8 B1): the egress helper of the remote control channel.  It is locked into an empty directory, so everything is bound at the start
# (-z now), and it links nothing but libc
CTRL_TX_TARGET = karidns-ctrl-tx
CTRL_TX_SRCS = src/ctrld/ctrl_tx.c $(CTL_TXREC_SRCS)
CTRL_HDRS = src/ctl/ctl_age.h src/ctl/ctl_txrec.h src/ctl/ctl_kcw.h src/ctl/ctl_kcr.h src/ctl/ctl_kca.h src/ctrld/ctrl_sub.h src/ctrld/ctrl_up.h src/ctrld/ctrl_obj.h src/ctrld/ctrl_kcw.h src/ctrld/ctrl_bulk_reg.h src/lib/dns_parent_watch.h
# karidns-ctrl: `serve` for the manager (FreeBSD), and the client commands, which also build on Linux.  It needs an OpenSSL with ML-KEM and ML-DSA (3.5) at run time: with an
# older one it builds, and every command and `serve` says what is missing.  CTRL_OPENSSL: the prefix of another OpenSSL than that of the system, for example
# /usr/local on FreeBSD 14 (make CTRL_OPENSSL=/usr/local karidns-ctrl).  Only these sources see its headers
CTRL_TARGET = karidns-ctrl
CTRL_CLIENT_SRCS = src/ctrld/ctrl_client.c src/ctrld/ctrl_call.c src/ctrld/ctrl_state.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_SRCS)
CTRL_SERVE_SRCS != [ "`uname -s`" = FreeBSD ] && echo src/ctrld/ctrl_serve.c src/ctrld/ctrl_admin.c src/ctrld/ctrl_kcw.c src/ctrld/ctrl_bulk_reg.c src/ctrld/ctrl_repl.c src/ctrld/ctrl_feed.c src/ctrld/ctrl_ages.c src/ctrld/ctrl_sub.c src/ctrld/ctrl_up.c src/ctrld/ctrl_obj.c src/lib/dns_krm.c src/ctl/ctl_kcw.c src/ctl/ctl_kcr.c src/ctl/ctl_kca.c || true
# `serve` packs what it gives to other servers (docs/kdctl1-spec.md 13.5)
CTRL_SERVE_LIBS != [ "`uname -s`" = FreeBSD ] && echo -lz || true
CTRL_SRCS = src/ctrld/ctrl_main.c $(CTRL_SERVE_SRCS) $(CTRL_CLIENT_SRCS)
CTRL_OPENSSL ?=
CTRL_SSL_CFLAGS != [ -z "$(CTRL_OPENSSL)" ] || echo "-I$(CTRL_OPENSSL)/include"
CTRL_SSL_LIBS != [ -z "$(CTRL_OPENSSL)" ] && echo "-lcrypto" || echo "$(CTRL_OPENSSL)/lib/libcrypto.so -Wl,-rpath,$(CTRL_OPENSSL)/lib"

# karidns-tls (0.8 A3): DNS over TLS in a process of its own.  The only program of the server that links libssl; karidns does not
TLS_TARGET = karidns-tls
TLS_LIB_SRCS = src/tls/tls_proxy.c src/tls/tls_conn.c src/tls/tls_ring.c src/tls/tls_ctx.c src/tls/tls_msg.c src/tls/tls_share.c src/tls/tls_client.c src/tls/tls_peer.c
TLS_SRCS = src/tls/karidns_tls.c $(TLS_LIB_SRCS)
TLS_HDRS = src/tls/tls_proxy.h src/tls/tls_client.h src/tls/tls_conn.h src/tls/tls_ring.h src/tls/tls_peer.h src/tls/tls_ctx.h src/tls/tls_msg.h src/tls/tls_sysca.h src/tls/tls_share.h src/lib/dns_parent_watch.h

# dag を構成するモジュール (dag.c 以外)。fuzz / unit test / asan ビルドでも共有する
DAG_MOD_SRCS = tools/common/dq_plat.c tools/common/dq_close.c tools/dag/dag_output_yaml.c tools/dag/dag_batch.c tools/dag/dag_plus_opts.c tools/dag/dag_axfr_client.c tools/dag/dag_xfr_scan.c tools/dag/dag_trace.c tools/dag/dag_trace_common.c tools/dag/dag_iter.c tools/dag/dag_roothints.c tools/common/dag_idn.c tools/dag/dag_tsig_client.c tools/dag/dag_edns_client.c tools/dag/dag_transport.c tools/dag/dag_http.c tools/dag/dag_tls.c tools/dag/dag_send.c tools/dag/dag_replay.c tools/common/dnstap_decode.c tools/dag/dag_pcap_l4.c tools/dag/dag_tcp_reassembly.c
DAG_TARGET = dag
DAG_SRCS = tools/dag/dag.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

DAG_OBJS = $(DAG_SRCS:.c=.o)

# dnsqps: the DNS query load generator (docs/dnsqps.md).  tools/dnsqps/dnsqps_xdp.c is the AF_XDP path: built when pkg-config finds libxdp and libbpf (Linux),
# without them dnsqps says so at run time and falls back (--io=xdp is an error, --io=auto uses sockets).  Windows and macOS build the sendto path.
DQ_XDP_CFLAGS_PROBE != (pkg-config --exists libxdp libbpf 2>/dev/null && echo "-DHAVE_XDP `pkg-config --cflags libxdp libbpf 2>/dev/null`") || true
DQ_XDP_CFLAGS ?= $(DQ_XDP_CFLAGS_PROBE)
DQ_XDP_LIBS_PROBE != [ -z "$(DQ_XDP_CFLAGS)" ] || pkg-config --libs libxdp libbpf 2>/dev/null || true
DQ_XDP_LIBS ?= $(DQ_XDP_LIBS_PROBE)
# the modules dnsqps and dnsswarm share
DQ_COMMON_SRCS = tools/common/dq_plat.c tools/common/dq_close.c tools/common/dq_text.c tools/common/dq_resp.c tools/common/dq_hist.c tools/common/dq_tcp_rx.c tools/common/dq_agent.c
DNSQPS_TARGET = dnsqps
DNSQPS_MOD_SRCS = tools/dnsqps/dnsqps_opts.c tools/dnsqps/dnsqps_query.c tools/dnsqps/dnsqps_stats.c tools/dnsqps/dnsqps_frame.c tools/dnsqps/dnsqps_io.c tools/dnsqps/dnsqps_xdp.c tools/dnsqps/dnsqps_netmap.c tools/dnsqps/dnsqps_tcp.c tools/dnsqps/dnsqps_tls.c tools/dnsqps/dnsqps_agent.c $(DQ_COMMON_SRCS)
DNSQPS_LIB_SRCS = $(DNS_LIB_SRCS)
DNSQPS_SRCS = tools/dnsqps/dnsqps.c $(DNSQPS_MOD_SRCS) $(DNSQPS_LIB_SRCS)
DNSQPS_OBJS = $(DNSQPS_SRCS:.c=.o)
TEST_DNSQPS_SRCS = tests/test_dnsqps.c $(DNSQPS_MOD_SRCS) $(DNSQPS_LIB_SRCS)
FUZZ_DNSQPS_RESP_TARGET = tests/fuzz/fuzz_dnsqps_resp
FUZZ_DNSQPS_RESP_SRCS = tests/fuzz/fuzz_dnsqps_resp.c tools/common/dq_resp.c tools/dnsqps/dnsqps_frame.c tools/common/dq_plat.c
FUZZ_DNSQPS_ARGS_TARGET = tests/fuzz/fuzz_dnsqps_args
FUZZ_DNSQPS_ARGS_SRCS = tests/fuzz/fuzz_dnsqps_args.c tools/dnsqps/dnsqps_opts.c tools/dnsqps/dnsqps_query.c tools/dnsqps/dnsqps_frame.c tools/common/dq_plat.c tools/common/dq_text.c $(DNSQPS_LIB_SRCS)
FUZZ_DNSQPS_TCP_TARGET = tests/fuzz/fuzz_dnsqps_tcp
FUZZ_DNSQPS_TCP_SRCS = tests/fuzz/fuzz_dnsqps_tcp.c tools/common/dq_close.c tools/common/dq_tcp_rx.c tools/common/dq_resp.c tools/dnsqps/dnsqps_frame.c tools/common/dq_plat.c
FUZZ_DNSQPS_MSG_TARGET = tests/fuzz/fuzz_dnsqps_msg
FUZZ_DNSQPS_MSG_SRCS = tests/fuzz/fuzz_dnsqps_msg.c tools/dnsqps/dnsqps_agent.c tools/dnsqps/dnsqps_stats.c tools/dnsqps/dnsqps_opts.c tools/dnsqps/dnsqps_query.c tools/dnsqps/dnsqps_frame.c $(DQ_COMMON_SRCS) $(DNSQPS_LIB_SRCS)

# dnsswarm: DNS clients that behave as real ones do (docs/dnsswarm.md)
DNSSWARM_TARGET = dnsswarm
DNSSWARM_MOD_SRCS = tools/dnsswarm/dnsswarm_opts.c tools/dnsswarm/dnsswarm_client.c tools/dnsswarm/dnsswarm_cache.c tools/dnsswarm/dnsswarm_msg.c tools/dnsswarm/dnsswarm_load.c tools/dnsswarm/dnsswarm_loop.c tools/dnsswarm/dnsswarm_io.c tools/dnsswarm/dnsswarm_report.c tools/dnsswarm/dnsswarm_agent.c $(DQ_COMMON_SRCS) src/lib/dns_cookie_wire.c
DNSSWARM_LIB_SRCS = $(DNS_LIB_SRCS)
DNSSWARM_SRCS = tools/dnsswarm/dnsswarm.c $(DNSSWARM_MOD_SRCS) $(DNSSWARM_LIB_SRCS)
DNSSWARM_OBJS = $(DNSSWARM_SRCS:.c=.o)
TEST_DQ_PLAT_SRCS = tests/test_dq_plat.c tools/common/dq_plat.c tools/common/dq_close.c
TEST_DNSSWARM_SRCS = tests/test_dnsswarm.c $(DNSSWARM_MOD_SRCS) $(DNSSWARM_LIB_SRCS)
FUZZ_DNSSWARM_RESP_TARGET = tests/fuzz/fuzz_dnsswarm_resp
FUZZ_DNSSWARM_RESP_SRCS = tests/fuzz/fuzz_dnsswarm_resp.c tools/dnsswarm/dnsswarm_client.c tools/dnsswarm/dnsswarm_cache.c tools/dnsswarm/dnsswarm_msg.c tools/common/dq_text.c tools/common/dq_resp.c src/lib/dns_cookie_wire.c $(DNSSWARM_LIB_SRCS)
FUZZ_DNSSWARM_MSG_TARGET = tests/fuzz/fuzz_dnsswarm_msg
FUZZ_DNSSWARM_MSG_SRCS = tests/fuzz/fuzz_dnsswarm_msg.c $(DNSSWARM_MOD_SRCS) $(DNSSWARM_LIB_SRCS)
FUZZ_DNSSWARM_ARGS_TARGET = tests/fuzz/fuzz_dnsswarm_args
FUZZ_DNSSWARM_ARGS_SRCS = tests/fuzz/fuzz_dnsswarm_args.c $(DNSSWARM_MOD_SRCS) $(DNSSWARM_LIB_SRCS)

KARICTL_TARGET = karictl
KARICTL_SRCS = tools/admin/karictl.c tools/admin/karictl_report.c tools/admin/karictl_remote.c src/lib/dns_mem_advice.c src/lib/dns_json.c
KARICTL_OBJS = $(KARICTL_SRCS:.c=.o)

# karidns-tapstat: aggregates the dnstap stream (POSIX only; not part of the Windows build of dag)
TAPSTAT_TARGET = karidns-tapstat
TAPSTAT_SRCS = tools/tapstat/karidns_tapstat.c tools/tapstat/tapstat_core.c tools/common/dnstap_decode.c $(DNS_LIB_SRCS)
TAPSTAT_OBJS = $(TAPSTAT_SRCS:.c=.o)

FUZZ_TARGET = tests/fuzz/fuzz_dns_wire
FUZZ_SRCS = tests/fuzz/fuzz_dns_wire.c $(WIRE_SRCS) src/server/xfr/dns_update_apply.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_zone_parser.c src/lib/dns_cidr.c

FUZZ_CORE_TARGET = tests/fuzz/fuzz_dns_server_core
FUZZ_CORE_SRCS = tests/fuzz/fuzz_dns_server_core.c $(SERVER_LIB_SRCS)

FUZZ_QUERY_ENGINE_TARGET = tests/fuzz/fuzz_query_engine
FUZZ_QUERY_ENGINE_SRCS = tests/fuzz/fuzz_query_engine.c $(SERVER_ENGINE_SRCS) $(PEER_LINK_SRCS)

FUZZ_XFR_PACKET_TARGET = tests/fuzz/fuzz_xfr_packet
FUZZ_XFR_PACKET_SRCS = tests/fuzz/fuzz_xfr_packet.c $(PDNS_XFR_DEPS)

FUZZ_DB_STREAM_TARGET = tests/fuzz/fuzz_db_stream
FUZZ_DB_STREAM_SRCS = tests/fuzz/fuzz_db_stream.c src/db/dns_db_stream.c src/server/dbsync/dns_db_install.c $(PDNS_XFR_DEPS)

# 0.7 M3: the zone image frames: framer, state machine, reassembly, zone_image_validate_ex(), the limits of a zone, on a stream or on the image the harness wraps in one
FUZZ_DB_IMAGE_FRAMES_TARGET = tests/fuzz/fuzz_db_image_frames
FUZZ_DB_IMAGE_FRAMES_SRCS = tests/fuzz/fuzz_db_image_frames.c src/db/dns_db_stream.c src/zone/dns_zone_image.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c $(WIRE_SRCS) src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c


FUZZ_PDNS_CONTENT_TARGET = tests/fuzz/fuzz_pdns_content
FUZZ_PDNS_CONTENT_SRCS = tests/fuzz/fuzz_pdns_content.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS)

FUZZ_NSEC3_REBUILD_TARGET = tests/fuzz/fuzz_nsec3_rebuild
FUZZ_PDNS_CATALOG_TARGET = tests/fuzz/fuzz_pdns_catalog
FUZZ_PDNS_CATALOG_SRCS = tests/fuzz/fuzz_pdns_catalog.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS)
FUZZ_NSEC3_REBUILD_SRCS = tests/fuzz/fuzz_nsec3_rebuild.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS)

FUZZ_ALIAS_RESPONSE_TARGET = tests/fuzz/fuzz_alias_response
FUZZ_ALIAS_RESPONSE_SRCS = tests/fuzz/fuzz_alias_response.c $(PDNS_XFR_DEPS)
FUZZ_FORWARD_RESPONSE_TARGET = tests/fuzz/fuzz_forward_response
FUZZ_FORWARD_RESPONSE_SRCS = tests/fuzz/fuzz_forward_response.c $(PDNS_XFR_DEPS)

FUZZ_PDNS_METADATA_TARGET = tests/fuzz/fuzz_pdns_metadata
FUZZ_PDNS_METADATA_SRCS = tests/fuzz/fuzz_pdns_metadata.c $(PDNS_DB_SRCS) $(CONF_SRCS) src/zone/dns_zone_image.c

FUZZ_DB_LOGLINE_TARGET = tests/fuzz/fuzz_db_logline
FUZZ_DB_LOGLINE_SRCS = tests/fuzz/fuzz_db_logline.c src/server/core/dns_child_log.c src/server/dbsync/dns_db_supervisor.c src/server/core/dns_priv_sandbox.c src/lib/dns_utils.c src/lib/dns_log_front.c

FUZZ_PLUGIN_MSG_TARGET = tests/fuzz/fuzz_plugin_msg
FUZZ_PLUGIN_MSG_SRCS = tests/fuzz/fuzz_plugin_msg.c src/server/core/dns_plugin_msg.c src/server/core/dns_log_state.c

FUZZ_DB_CHECKLINE_TARGET = tests/fuzz/fuzz_db_checkline
FUZZ_DB_CHECKLINE_SRCS = tests/fuzz/fuzz_db_checkline.c $(CONF_ZFIRST_SRCS) $(CHECK_SRCS)

FUZZ_DYNAMIC_UPDATE_TARGET = tests/fuzz/fuzz_dynamic_update
FUZZ_DYNAMIC_UPDATE_SRCS = tests/fuzz/fuzz_dynamic_update.c $(UPDATE_SRCS) $(RESP_CONF_SRCS) $(RCU_SRCS) $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c $(SERVER_EXT_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c

FUZZ_ZONE_TARGET = tests/fuzz/fuzz_zone_parser
FUZZ_ZONE_SRCS = tests/fuzz/fuzz_zone_parser.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c $(WIRE_SRCS) src/lib/dns_cidr.c

FUZZ_ZONE_IMAGE_TARGET = tests/fuzz/fuzz_zone_image
FUZZ_ZONE_IMAGE_SRCS = tests/fuzz/fuzz_zone_image.c src/zone/dns_zone_image.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c $(WIRE_SRCS) src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c

FUZZ_ZONE_IMAGE_VALIDATE_TARGET = tests/fuzz/fuzz_zone_image_validate
FUZZ_ZONE_IMAGE_VALIDATE_SRCS = tests/fuzz/fuzz_zone_image_validate.c $(SERVER_ENGINE_SRCS) $(PEER_LINK_SRCS)

FUZZ_JSON_ESCAPE_TARGET = tests/fuzz/fuzz_json_escape
FUZZ_JSON_ESCAPE_SRCS = tests/fuzz/fuzz_json_escape.c src/lib/dns_diag.c src/lib/dns_json.c
FUZZ_DELEG_TARGET = tests/fuzz/fuzz_deleg
FUZZ_DELEG_SRCS = tests/fuzz/fuzz_deleg.c src/lib/dns_cidr.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c
FUZZ_IP_TEXT_TARGET = tests/fuzz/fuzz_ip_text
FUZZ_IP_TEXT_SRCS = tests/fuzz/fuzz_ip_text.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c
FUZZ_KRS_TARGET = tests/fuzz/fuzz_zone_krs
FUZZ_KRS_SRCS = tests/fuzz/fuzz_zone_krs.c $(KRS_SRCS) src/zone/dns_zone_krs_build.c src/zone/dns_zone_canon.c src/zone/dns_zone_image.c $(CONF_SRCS)
FUZZ_KRD_TARGET = tests/fuzz/fuzz_zone_krd
FUZZ_KRD_SRCS = tests/fuzz/fuzz_zone_krd.c $(KRS_SRCS) src/zone/dns_zone_krs_diff.c src/zone/dns_zone_canon.c src/zone/dns_zone_image.c $(CONF_SRCS)
FUZZ_KRM_TARGET = tests/fuzz/fuzz_krm
FUZZ_KRM_SRCS = tests/fuzz/fuzz_krm.c src/lib/dns_krm.c
FUZZ_ZONE_SETTINGS_TARGET = tests/fuzz/fuzz_zone_settings
FUZZ_ZONE_SETTINGS_SRCS = tests/fuzz/fuzz_zone_settings.c src/config/dns_zone_settings.c $(CONF_SRCS)
FUZZ_XFR_STATE_TARGET = tests/fuzz/fuzz_xfr_state
FUZZ_XFR_STATE_SRCS = tests/fuzz/fuzz_xfr_state.c src/server/store/dns_xfr_state.c
FUZZ_IPC_FRAME_TARGET = tests/fuzz/fuzz_ipc_frame
FUZZ_IPC_FRAME_SRCS = tests/fuzz/fuzz_ipc_frame.c
FUZZ_TLS_BACKEND_TARGET = tests/fuzz/fuzz_tls_frames_backend
FUZZ_TLS_BACKEND_SRCS = tests/fuzz/fuzz_tls_frames_backend.c src/tls/tls_ring.c src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/lib/dns_log_front.c
FUZZ_TLS_PROXY_TARGET = tests/fuzz/fuzz_tls_frames_proxy
FUZZ_TLS_PROXY_SRCS = tests/fuzz/fuzz_tls_frames_proxy.c src/tls/tls_ring.c src/tls/tls_conn.c
FUZZ_TLS_PEER_TARGET = tests/fuzz/fuzz_tls_peer_frames
FUZZ_TLS_PEER_SRCS = tests/fuzz/fuzz_tls_peer_frames.c src/tls/tls_ring.c src/tls/tls_msg.c src/tls/tls_peer.c src/server/core/dns_tls_link.c src/server/core/dns_tls_peer.c src/lib/dns_log_front.c

FUZZ_ZONE_CHANGES_TARGET = tests/fuzz/fuzz_zone_changes
FUZZ_ZONE_CHANGES_SRCS = tests/fuzz/fuzz_zone_changes.c src/zoneio/dns_zone_changes.c src/zoneio/dns_zone_render.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS)
# karidns-signzone: the engine, the verifier and what they read and write (the sources of the tool without tools/admin/karidns_signzone.c)
SIGNZONE_LIB_SRCS = src/zone/dns_zone_sign.c src/zone/dns_zone_masterfmt.c src/zone/dns_zone_dnssec.c src/zone/dns_zone_dnssec_verify.c src/zone/dns_zone_canon.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c src/db/dns_presigned.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c
FUZZ_DNSSEC_KEY_TARGET = tests/fuzz/fuzz_dnssec_key_text
FUZZ_DNSSEC_KEY_SRCS = tests/fuzz/fuzz_dnssec_key_text.c src/lib/dns_dnssec_key.c src/lib/dns_dnssec_alg.c
FUZZ_SIGNZONE_TARGET = tests/fuzz/fuzz_signzone
FUZZ_SIGNZONE_SRCS = tests/fuzz/fuzz_signzone.c $(SIGNZONE_LIB_SRCS)
FUZZ_KEY_FILE_TARGET = tests/fuzz/fuzz_key_file
FUZZ_KEY_FILE_SRCS = tests/fuzz/fuzz_key_file.c $(SIGNZONE_LIB_SRCS)
FUZZ_DNSSEC_VERIFY_TARGET = tests/fuzz/fuzz_dnssec_verify
FUZZ_DNSSEC_VERIFY_SRCS = tests/fuzz/fuzz_dnssec_verify.c $(SIGNZONE_LIB_SRCS)
FUZZ_ZONE_TEXT_TARGET = tests/fuzz/fuzz_zone_text
FUZZ_ZONE_TEXT_SRCS = tests/fuzz/fuzz_zone_text.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c src/db/dns_presigned.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c $(WIRE_SRCS) src/lib/dns_cidr.c
# the control channel (src/ctl/): the wire formats, the handshake and enrollment state machines, the DATA packets of a session
FUZZ_CTL_WIRE_TARGET = tests/fuzz/fuzz_ctl_wire
FUZZ_CTL_WIRE_SRCS = tests/fuzz/fuzz_ctl_wire.c $(CTL_SRCS)
FUZZ_CTL_HS_TARGET = tests/fuzz/fuzz_ctl_hs
FUZZ_CTL_HS_SRCS = tests/fuzz/fuzz_ctl_hs.c $(CTL_NOKEYS_SRCS)
FUZZ_CTL_DATA_TARGET = tests/fuzz/fuzz_ctl_data
FUZZ_CTL_DATA_SRCS = tests/fuzz/fuzz_ctl_data.c $(CTL_SRCS)
FUZZ_CONF_TARGET = tests/fuzz/fuzz_conf_parser
FUZZ_CONF_SRCS = tests/fuzz/fuzz_conf_parser.c $(CONF_SRCS)

FUZZ_TSIG_TARGET = tests/fuzz/fuzz_tsig_sign
FUZZ_TSIG_SRCS = tests/fuzz/fuzz_tsig_sign.c $(DNS_LIB_SRCS)

FUZZ_DAG_TARGET = tests/fuzz/fuzz_dag_response
FUZZ_DAG_SRCS = tests/fuzz/fuzz_dag_response.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_TSIG_VERIFY_TARGET = tests/fuzz/fuzz_tsig_verify
FUZZ_TSIG_VERIFY_SRCS = tests/fuzz/fuzz_tsig_verify.c $(DNS_LIB_SRCS)

FUZZ_DAG_ITER_TARGET = tests/fuzz/fuzz_dag_iter_classify
FUZZ_DAG_ITER_SRCS = tests/fuzz/fuzz_dag_iter_classify.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_HASH_TARGET = tests/fuzz/fuzz_dag_hash
FUZZ_DAG_HASH_SRCS = tests/fuzz/fuzz_dag_hash.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_CHUNKED_HTTP_TARGET = tests/fuzz/fuzz_dag_chunked_http
FUZZ_DAG_CHUNKED_HTTP_SRCS = tests/fuzz/fuzz_dag_chunked_http.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_RDATA_YAML_TARGET = tests/fuzz/fuzz_dag_rdata_yaml
FUZZ_DAG_RDATA_YAML_SRCS = tests/fuzz/fuzz_dag_rdata_yaml.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_AXFR_STREAM_TARGET = tests/fuzz/fuzz_dag_axfr_stream
FUZZ_DAG_AXFR_STREAM_SRCS = tests/fuzz/fuzz_dag_axfr_stream.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_CLI_ARGS_TARGET = tests/fuzz/fuzz_dag_cli_args
FUZZ_DAG_CLI_ARGS_SRCS = tests/fuzz/fuzz_dag_cli_args.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_BATCH_FILE_TARGET = tests/fuzz/fuzz_dag_batch_file
FUZZ_DAG_BATCH_FILE_SRCS = tests/fuzz/fuzz_dag_batch_file.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)

FUZZ_DAG_REPLAY_PCAP_READER_TARGET = tests/fuzz/fuzz_dag_replay_pcap_reader
FUZZ_DAG_REPLAY_PCAP_READER_SRCS = tests/fuzz/fuzz_dag_replay_pcap_reader.c $(DAG_REPLAY_SRCS) tools/dag/dag_pcap_l4.c tools/dag/dag_tcp_reassembly.c $(DNS_LIB_SRCS)

FUZZ_DAG_REPLAY_DIFF_TARGET = tests/fuzz/fuzz_dag_replay_diff
FUZZ_DAG_REPLAY_DIFF_SRCS = tests/fuzz/fuzz_dag_replay_diff.c $(DAG_REPLAY_SRCS) tools/dag/dag_pcap_l4.c tools/dag/dag_tcp_reassembly.c $(DNS_LIB_SRCS)

FUZZ_CTL_TXREC_TARGET = tests/fuzz/fuzz_ctl_txrec
FUZZ_CTL_TXREC_SRCS = tests/fuzz/fuzz_ctl_txrec.c $(CTL_TXREC_SRCS)
FUZZ_CTRL_JSON_TARGET = tests/fuzz/fuzz_ctrl_json
FUZZ_CTRL_JSON_SRCS = tests/fuzz/fuzz_ctrl_json.c src/ctrld/ctrl_json.c src/lib/dns_json.c
FUZZ_CTRL_STATE_TARGET = tests/fuzz/fuzz_ctrl_state
FUZZ_CTRL_STATE_SRCS = tests/fuzz/fuzz_ctrl_state.c src/ctrld/ctrl_client.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_NOKEYS_SRCS)
FUZZ_CTRL_ADMIN_TARGET = tests/fuzz/fuzz_ctrl_admin
FUZZ_CTRL_ADMIN_SRCS = tests/fuzz/fuzz_ctrl_admin.c src/ctrld/ctrl_state.c src/ctrld/ctrl_kcw.c src/ctrld/ctrl_bulk_reg.c src/ctrld/ctrl_repl.c src/ctrld/ctrl_feed.c src/ctrld/ctrl_ages.c src/ctrld/ctrl_sub.c src/ctrld/ctrl_up.c src/ctrld/ctrl_obj.c src/ctrld/ctrl_client.c src/lib/dns_krm.c src/ctl/ctl_kcr.c src/ctl/ctl_kca.c src/ctl/ctl_kcw.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_NOKEYS_SRCS)
FUZZ_CTRL_KCW_BACKEND_TARGET = tests/fuzz/fuzz_ctrl_kcw_backend
FUZZ_CTRL_KCW_BACKEND_SRCS = tests/fuzz/fuzz_ctrl_kcw_backend.c src/server/core/dns_ctrl_enc.c $(RESP_CONF_SRCS) src/ctl/ctl_wire.c $(CTL_KCW_SRCS)
FUZZ_CTRL_KCW_DAEMON_TARGET = tests/fuzz/fuzz_ctrl_kcw_daemon
FUZZ_CTRL_KCW_DAEMON_SRCS = tests/fuzz/fuzz_ctrl_kcw_daemon.c src/ctl/ctl_kcw.c $(CTL_SRCS)
FUZZ_CTRL_KCR_BACKEND_TARGET = tests/fuzz/fuzz_ctrl_kcr_backend
FUZZ_CTRL_KCR_BACKEND_SRCS = $(TEST_REPL_PUB_SRCS:tests/test_repl_pub.c=tests/fuzz/fuzz_ctrl_kcr_backend.c)
FUZZ_CTRL_KCR_DAEMON_TARGET = tests/fuzz/fuzz_ctrl_kcr_daemon
FUZZ_CTRL_KCR_DAEMON_SRCS = $(TEST_CTRL_REPL_SRCS:tests/test_ctrl_repl.c=tests/fuzz/fuzz_ctrl_kcr_daemon.c)
FUZZ_CTRL_KCA_BACKEND_TARGET = tests/fuzz/fuzz_ctrl_kca_backend
FUZZ_CTRL_KCA_BACKEND_SRCS = tests/fuzz/fuzz_ctrl_kca_backend.c $(ENGINE_SANDBOX_SRCS) $(REPL_SUB_DEP_SRCS) $(KRS_SRCS) src/zone/dns_zone_krs_diff.c src/zone/dns_zone_canon.c src/ctl/ctl_wire.c src/server/store/dns_xfr_state.c $(TEST_SYSLOG_QUIET)
# the zones that karidns-ctrl takes from other servers: their objects, and everything around them (it includes ctrl_sub.c)
FUZZ_CTRL_OBJ_TARGET = tests/fuzz/fuzz_ctrl_obj
FUZZ_CTRL_OBJ_SRCS = tests/fuzz/fuzz_ctrl_obj.c src/ctrld/ctrl_obj.c $(CTL_SRCS)
FUZZ_CTRL_SUB_TARGET = tests/fuzz/fuzz_ctrl_sub
FUZZ_CTRL_SUB_SRCS = tests/fuzz/fuzz_ctrl_sub.c src/ctrld/ctrl_ages.c src/ctrld/ctrl_obj.c src/lib/dns_krm.c src/ctl/ctl_kca.c src/ctl/ctl_txrec.c $(CTL_SRCS)
FUZZ_KARICTL_REPORT_TARGET = tests/fuzz/fuzz_karictl_report
FUZZ_KARICTL_REPORT_SRCS = tests/fuzz/fuzz_karictl_report.c tools/admin/karictl_report.c
FUZZ_TAPSTAT_TARGET = tests/fuzz/fuzz_tapstat
FUZZ_TAPSTAT_SRCS = tests/fuzz/fuzz_tapstat.c tools/tapstat/tapstat_core.c tools/common/dnstap_decode.c $(DNS_LIB_SRCS)

FUZZ_DAG_TCP_REASSEMBLY_TARGET = tests/fuzz/fuzz_dag_tcp_reassembly
FUZZ_DAG_TCP_REASSEMBLY_SRCS = tests/fuzz/fuzz_dag_tcp_reassembly.c tools/dag/dag_tcp_reassembly.c tools/dag/dag_pcap_l4.c $(DAG_REPLAY_SRCS) $(DNS_LIB_SRCS)

.PHONY: distclean
.PHONY: dnsqps_test fuzz_dnsqps_resp fuzz_dnsqps_args fuzz_dnsqps_msg fuzz_dnsqps_tcp
.PHONY: dq_plat_test dnsswarm_test fuzz_dnsswarm_resp fuzz_dnsswarm_msg fuzz_dnsswarm_args
.PHONY: set-version tapstat_test all clean run fuzz zone2kdb dbloader-check-drivers db_sqlite3_test db_pgsql_test fuzz_core fuzz_dnssec_key_text fuzz_deleg fuzz_signzone fuzz_key_file fuzz_dnssec_verify fuzz_query_engine fuzz_zone_image fuzz_zone_image_validate fuzz_zone_krs fuzz_zone_krd fuzz_krm fuzz_zone_settings fuzz_xfr_packet fuzz_dynamic_update fuzz_db_stream fuzz_db_image_frames fuzz_pdns_content fuzz_pdns_metadata fuzz_db_checkline fuzz_json_escape fuzz_zone_text fuzz_zone_changes fuzz_db_logline fuzz_plugin_msg fuzz_nsec3_rebuild fuzz_pdns_catalog fuzz_alias_response fuzz_forward_response fuzz_xfr_state fuzz_ipc_frame fuzz_tls_frames_backend fuzz_tls_frames_proxy fuzz_tls_peer_frames fuzz_ip_text fuzz_ctl_wire fuzz_ctl_hs fuzz_ctl_data fuzz_ctrl_admin fuzz_ctrl_kcw_backend fuzz_ctrl_kcw_daemon fuzz_ctrl_kcr_backend fuzz_ctrl_kcr_daemon fuzz_ctrl_kca_backend fuzz_ctrl_obj fuzz_ctrl_sub fuzz_ctrl_state fuzz_ctrl_json fuzz_ctl_txrec clean-fuzz asan tsan fuzz_tsig fuzz_dag fuzz_tsig_verify tools response_cache_test \ fuzz_karictl_report
	fuzz_dag_hash fuzz_dag_iter_classify fuzz_dag_chunked_http fuzz_dag_rdata_yaml fuzz_dag_axfr_stream fuzz_dag_cli_args fuzz_dag_batch_file \
	fuzz_dag_replay_pcap_reader fuzz_dag_replay_diff fuzz_dag_tcp_reassembly \
	fuzz_dag_all fuzz_dag_test fuzz_karidns fuzz_karidns_test fuzz_all fuzz_test \
	pdns_reader_test presigned_test zone_text_test zone_import_test db_supervisor_test plugin_msg_test crash_record_test zone2sql karicheck_matrix_test unit-tests unit-tests-asan unit-tests-portable unit-tests-portable-asan test test-all rfc_vectors_test cidr_test tinydns_test asan_test include_test config_directives_test dns_diag_test mem_advice_test karictl_report_test error_codes_test wire_helpers_test zone_image_test zone_parser_paths_test tinydns_paths_test sig0_sign_test snapshot_rebuild_test repl_pub_test repl_sub_test dnssec_proofs_test deleg_test qe_protocol_test dag_format_test dag_iter_test dag_reassembly_test hash_test vulnerability_test \
	dnstap_test edns_ecs_test dynamic_update_test axfr_ixfr_test rrl_test query_expanded_test sweep-tests unit-test-bins unit-test-bins-asan coverage_sweep_test coverage_sweep_dag_test coverage_sweep_net_test coverage_sweep_tools_test \
	coverage coverage-build coverage-run coverage-report coverage-clean coverage-suite-check

all: $(TARGET) $(TLS_TARGET) $(CTRL_TARGET) $(CTRL_TX_TARGET) $(DAG_TARGET) $(KARICTL_TARGET) $(TAPSTAT_TARGET) karicheck karidns-signzone $(DNSQPS_TARGET) $(DNSSWARM_TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lcrypto

$(TLS_TARGET): $(TLS_SRCS) $(TLS_HDRS)
	$(CC_DEPS) $(CFLAGS) $(TLS_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto

# the same under ASan / UBSan and ThreadSanitizer (without the sandbox: their run-time opens files), for tests/run_dot_test.sh with TLSBIN=
karidns-tls-asan: $(TLS_SRCS) $(TLS_HDRS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(TLS_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto

karidns-tls-tsan: $(TLS_SRCS) $(TLS_HDRS)
	$(CC_DEPS) $(TSAN_CFLAGS) $(TLS_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lssl -lcrypto

$(CTRL_TARGET): $(CTRL_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) $(CTRL_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS) $(CTRL_SERVE_LIBS) $(CTRL_PROFILE)

$(CTRL_TARGET)-test: $(CTRL_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) -DKARIDNS_CTRL_TEST '-DSHUN_US=(90*CTL_SEC)' $(CTRL_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS) $(CTRL_SERVE_LIBS)

# ... and with a clock window of 3 s, so that a server that has lost its replay record waits 16 s and not 250 (docs/kdctl1-spec.md 7.3)
$(CTRL_TARGET)-short: $(CTRL_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) -DKARIDNS_CTRL_TEST '-DCTL_CLOCK_WINDOW=(3*CTL_SEC)' $(CTRL_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS) $(CTRL_SERVE_LIBS)

# the attacker of tests/run_ctrl_silence_test.sh (FreeBSD)
ctrl_forge: tests/ctrl_forge.c src/ctrld/ctrl_client.c $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) tests/ctrl_forge.c src/ctrld/ctrl_state.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS)

# the client of tests/run_ctrl_bulk_test.sh, with the client code of karidns-ctrl
ctrl_bulk_client: tests/ctrl_bulk_client.c tests/ctrl_bulk_object.h src/ctrld/ctrl_client.c $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) tests/ctrl_bulk_client.c src/ctrld/ctrl_client.c src/ctrld/ctrl_state.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS)

# the peer of tests/run_repl_publish_test.sh, which takes a feed
CTRL_REPL_CLIENT_SRCS = tests/ctrl_repl_client.c src/ctrld/ctrl_client.c src/ctrld/ctrl_state.c src/ctrld/ctrl_json.c src/ctl/ctl_txrec.c $(CTL_SRCS) src/lib/dns_krm.c $(KRS_SRCS) src/zone/dns_zone_canon.c src/zone/dns_zone_image.c $(CONF_SRCS)
# in place of the server that takes zones: tests/run_replicate_ctrl_test.sh (FreeBSD)
CTRL_SUB_SERVER_SRCS = tests/ctrl_sub_server.c src/ctl/ctl_kca.c $(CTL_TXREC_SRCS) src/lib/dns_krm.c $(KRS_SRCS) src/zone/dns_zone_canon.c src/zone/dns_zone_image.c $(CONF_SRCS)
ctrl_sub_server: $(CTRL_SUB_SERVER_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CFLAGS) $(CTRL_SUB_SERVER_SRCS) -o $@ $(LDFLAGS) -lcrypto -lz

ctrl_repl_client: $(CTRL_REPL_CLIENT_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CTRL_SSL_CFLAGS) $(CFLAGS) $(CTRL_REPL_CLIENT_SRCS) -o $@ $(LDFLAGS) $(CTRL_SSL_LIBS) -lz

$(CTRL_TX_TARGET): $(CTRL_TX_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CFLAGS) $(CTRL_TX_SRCS) -o $@ $(LDFLAGS) $(CTRL_PROFILE)

# the same with the test hooks of docs/kdctl1-spec.md 18.1 (K2), for tests/run_ctrl_*_test.sh; never installed
$(CTRL_TX_TARGET)-test: $(CTRL_TX_SRCS) $(CTRL_HDRS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_CTRL_TEST $(CTRL_TX_SRCS) -o $@ $(LDFLAGS)

$(KARICTL_TARGET): $(KARICTL_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lcrypto

$(TAPSTAT_TARGET): $(TAPSTAT_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lcrypto

$(DAG_TARGET): $(DAG_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS) $(WIN_LDFLAGS)

$(DNSQPS_TARGET): $(DNSQPS_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lssl -lcrypto -lz $(DQ_XDP_LIBS) $(WIN_LDFLAGS)

$(DNSSWARM_TARGET): $(DNSSWARM_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lssl -lcrypto -lz $(WIN_LDFLAGS)

# the two files that see HAVE_XDP; the other objects do not need the flags of libxdp
tools/dnsqps/dnsqps_io.o: tools/dnsqps/dnsqps_io.c
	$(CC) $(CFLAGS) $(DQ_XDP_CFLAGS) $(DEPFLAGS) -c tools/dnsqps/dnsqps_io.c -o $@

tools/dnsqps/dnsqps_xdp.o: tools/dnsqps/dnsqps_xdp.c
	$(CC) $(CFLAGS) $(DQ_XDP_CFLAGS) $(DEPFLAGS) -c tools/dnsqps/dnsqps_xdp.c -o $@

KARICHECK_OBJS = $(KARICHECK_LIB_SRCS:.c=.o)
karicheck: VERSION tools/admin/karicheck.c $(KARICHECK_OBJS)
	$(CC_DEPS) $(CFLAGS) tools/admin/karicheck.c $(KARICHECK_OBJS) -o karicheck $(LDFLAGS) -lssl -lcrypto

# The test build of karicheck that logs the code of every message (KARICHECK_CODE_LOG, tests/run_karicheck_codes_test.sh).  The shipped
# karicheck has no such code: this one is compiled from the sources with -DKARIDNS_DIAG_CODELOG, not from the shared objects.
KARICHECK_CODELOG_SRCS = tools/admin/karicheck.c $(KARICHECK_LIB_SRCS)
karicheck-codelog: $(KARICHECK_CODELOG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_DIAG_CODELOG $(KARICHECK_CODELOG_SRCS) -o karicheck-codelog $(LDFLAGS) -lssl -lcrypto

# karidns-signzone (docs/karidns-signzone.md): KariDNS's own DNSSEC zone signer.  The engine and the verifier are src/zone/dns_zone_sign.c and
# dns_zone_dnssec_verify.c (what they share: dns_zone_dnssec.c), the keys src/lib/dns_dnssec_key.c; the zone text goes through src/zoneio.
SIGNZONE_TARGET = karidns-signzone
SIGNZONE_SRCS = tools/admin/karidns_signzone.c $(SIGNZONE_LIB_SRCS)
karidns-signzone: VERSION $(SIGNZONE_SRCS)
	$(CC_DEPS) $(CFLAGS) $(SIGNZONE_SRCS) -o $(SIGNZONE_TARGET) $(LDFLAGS) -lcrypto

# Header dependencies: every rule that compiles one object passes $(DEPFLAGS), so the compiler writes X.d next to X.o (X.asan.d next to
# X.asan.o, ...): the object and the headers it really includes, and (-MP) an empty rule per header, so a removed header is no error.  The
# rules that compile and link many sources in one command run $(CC_DEPS) (tools/cc_deps.sh), which writes OUT.d next to the program (with VERSION).
# The .d files are read at the end of this file.  A stale object with an old struct layout links without a word, so a header change rebuilds
# exactly what includes it (this replaces the coarse "every object depends on every header" of review Makefile [1], which covered only the
# objects and rebuilt all of them).  An object or program built before the .d files existed has none: run make clean once.  GNU make 3.81
# (macOS; no `!=`) does not read the .d files.  DEPFLAGS= turns off the .d files of the objects.
DEPFLAGS ?= -MMD -MP
CC_DEPS = sh tools/cc_deps.sh $(CC)
# VERSION: -DKARIDNS_VERSION comes from it, and a new number must not leave objects that print the old one.
ALL_C != ls src/*/*.c src/*/*/*.c tools/*/*.c tests/*.c tests/fuzz/*.c 2>/dev/null
$(ALL_C:.c=.o) $(ALL_C:.c=.uta.o) $(ALL_C:.c=.utn.o) $(ALL_C:.c=.fz.o) $(ALL_C:.c=.asan.o) $(ALL_C:.c=.tsan.o) $(ALL_C:.c=.ev.o): VERSION

.SUFFIXES: .c .o

.c.o:
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

# The objects are built by the suffix rule above.  The main tools/dag/ headers of dag's objects are listed for a make that does not read the .d files
# (GNU make 3.81 of macOS, see DEPFLAGS above); run make clean after other header changes.
tools/dag/dag.o: tools/dag/dag.c tools/dag/dag_internal.h tools/dag/dag_tls.h tools/dag/dag_plus_opts.h tools/dag/dag_output_yaml.h tools/dag/dag_batch.h tools/dag/dag_axfr_client.h tools/dag/dag_trace.h tools/dag/dag_iter.h tools/dag/dag_tsig_client.h tools/dag/dag_edns_client.h tools/dag/dag_transport.h
tools/dag/dag_output_yaml.o: tools/dag/dag_output_yaml.c tools/dag/dag_output_yaml.h tools/dag/dag_internal.h
tools/dag/dag_batch.o: tools/dag/dag_batch.c tools/dag/dag_batch.h tools/dag/dag_internal.h tools/dag/dag_plus_opts.h
tools/dag/dag_axfr_client.o: tools/dag/dag_axfr_client.c tools/dag/dag_axfr_client.h tools/dag/dag_internal.h tools/dag/dag_xfr_scan.h
tools/dag/dag_xfr_scan.o: tools/dag/dag_xfr_scan.c tools/dag/dag_xfr_scan.h
tools/dag/dag_trace.o: tools/dag/dag_trace.c tools/dag/dag_trace.h tools/dag/dag_trace_common.h tools/dag/dag_internal.h tools/dag/dag_output_yaml.h tools/dag/dag_axfr_client.h
tools/dag/dag_trace_common.o: tools/dag/dag_trace_common.c tools/dag/dag_trace_common.h tools/dag/dag_internal.h
tools/dag/dag_iter.o: tools/dag/dag_iter.c tools/dag/dag_iter.h tools/dag/dag_roothints.h tools/dag/dag_trace_common.h tools/dag/dag_internal.h tools/dag/dag_output_yaml.h tools/dag/dag_axfr_client.h
tools/dag/dag_roothints.o: tools/dag/dag_roothints.c tools/dag/dag_roothints.h tools/dag/dag_internal.h
tools/common/dag_idn.o: tools/common/dag_idn.c tools/common/dag_idn.h
tools/dag/dag_plus_opts.o: tools/dag/dag_plus_opts.c tools/dag/dag_plus_opts.h
tools/dag/dag_tsig_client.o: tools/dag/dag_tsig_client.c tools/dag/dag_tsig_client.h tools/dag/dag_internal.h
tools/dag/dag_edns_client.o: tools/dag/dag_edns_client.c tools/dag/dag_edns_client.h tools/dag/dag_internal.h
tools/dag/dag_transport.o: tools/dag/dag_transport.c tools/dag/dag_transport.h tools/dag/dag_internal.h tools/dag/dag_http.h tools/dag/dag_tls.h tools/dag/dag_send.h
tools/dag/dag_pcap_l4.o: tools/dag/dag_pcap_l4.c tools/dag/dag_pcap_l4.h
tools/dag/dag_tcp_reassembly.o: tools/dag/dag_tcp_reassembly.c tools/dag/dag_tcp_reassembly.h tools/dag/dag_pcap_l4.h
tools/dag/dag_tls.o: tools/dag/dag_tls.c tools/dag/dag_tls.h tools/dag/dag_internal.h tools/common/dq_close.h tools/common/dq_plat.h
tools/dag/dag_send.o: tools/dag/dag_send.c tools/dag/dag_send.h tools/dag/dag_internal.h
tools/dag/dag_http.o: tools/dag/dag_http.c tools/dag/dag_http.h tools/dag/dag_internal.h
tools/dag/dag_replay.o: tools/dag/dag_replay.c tools/dag/dag_replay.h tools/dag/dag_plus_opts.h tools/dag/dag_pcap_l4.h tools/dag/dag_tcp_reassembly.h tools/dag/dag_http.h tools/dag/dag_tls.h tools/dag/dag_send.h tools/dag/dag_xfr_scan.h

# 0.6.2: the quiet syslog() of the unit tests (tests/test_syslog_quiet.c): their error paths do not fill the system log
TEST_SYSLOG_QUIET = tests/test_syslog_quiet.c
TEST_CIDR_SRCS = tests/test_cidr.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c $(TEST_SYSLOG_QUIET)
TEST_DBSTREAM_SRCS = tests/test_db_stream.c src/db/dns_db_stream.c src/db/dns_db_checkproto.c $(DNS_LIB_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DB_REGISTRY_SRCS = tests/test_db_registry.c src/server/dbsync/dns_db_install.c src/db/dns_db_stream.c $(PDNS_XFR_DEPS) $(TEST_SYSLOG_QUIET)
TEST_ZONE_DIR_SRCS = tests/test_zone_dir.c $(PDNS_XFR_DEPS) $(TEST_SYSLOG_QUIET)
TEST_PRESIGNED_SRCS = tests/test_presigned.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS) $(TEST_SYSLOG_QUIET)
TEST_ZONE_TEXT_SRCS = tests/test_zone_text.c src/zoneio/dns_zone_render.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) $(CONF_SRCS) src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_ZONE_IMPORT_BASE = tests/test_zone_import.c src/zoneio/dns_zone_import.c src/zoneio/dns_zone_changes.c src/zoneio/dns_zone_export.c src/zoneio/dns_zone_msg.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) src/zone/dns_zone_lint.c src/zone/dns_zone_canon.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_DB_SUPERVISOR_SRCS = tests/test_db_supervisor.c src/server/core/dns_child_log.c src/server/dbsync/dns_db_supervisor.c src/server/core/dns_priv_sandbox.c src/lib/dns_utils.c src/lib/dns_log_front.c $(TEST_SYSLOG_QUIET)
TEST_PDNS_READER_SRCS = tests/test_pdns_reader.c tests/db/zone2sql_lib.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) $(PDNS_XFR_DEPS) src/zone/dns_zone_canon.c $(KRS_SRCS) $(TEST_SYSLOG_QUIET)
TEST_TINYDNS_SRCS = tests/test_tinydns_parser.c $(CONF_ZFIRST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_ASAN_SRCS = tests/test_asan_overflow.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c $(WIRE_SRCS) src/server/xfr/dns_update_apply.c src/server/query/dns_edns_resp.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(TEST_SYSLOG_QUIET)
TEST_CONF_SRCS = tests/test_conf_include.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DNSDIAG_SRCS = tests/test_dns_diag.c src/lib/dns_json.c $(TEST_SYSLOG_QUIET)
TEST_CONFDIR_SRCS = tests/test_config_directives.c src/config/dns_config_parser.c src/lib/dns_diag.c $(WIRE_SRCS) src/server/xfr/dns_update_apply.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(TEST_SYSLOG_QUIET)
TEST_ACLM_SRCS = tests/test_acl_match.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_LISTEN_SRCS = tests/test_listen_on.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_XFROPTS_SRCS = tests/test_xfr_opts.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_SRVSTMT_SRCS = tests/test_server_stmt.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_WIREHELP_SRCS = tests/test_wire_helpers.c src/config/dns_config_parser.c src/lib/dns_diag.c $(WIRE_SRCS) src/server/query/dns_edns_resp.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(TEST_SYSLOG_QUIET)
TEST_ZONEIMAGE_SRCS = tests/test_zone_image.c src/zone/dns_zone_image.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_ZONEPATHS_SRCS = tests/test_zone_parser_paths.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_TINYPATHS_SRCS = tests/test_tinydns_paths.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_SIG0_SRCS = tests/test_sig0_sign.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
TEST_SNAPREBUILD_SRCS = tests/test_snapshot_rebuild.c $(ENGINE_SANDBOX_SRCS) $(TEST_SYSLOG_QUIET)
# the thread of the feeds (publish-feed): the test includes dns_repl_pub.c
TEST_REPL_PUB_SRCS = tests/test_repl_pub.c $(ENGINE_SANDBOX_SRCS) $(KRS_SRCS) src/zone/dns_zone_krs_diff.c src/zone/dns_zone_krs_build.c src/zone/dns_zone_canon.c src/ctl/ctl_kcr.c src/ctl/ctl_wire.c src/server/xfr/dns_repl_manifest.c src/lib/dns_krm.c src/server/store/dns_xfr_state.c $(TEST_SYSLOG_QUIET)
# ... and the one that takes those of other servers (replicate): the test includes dns_repl_sub.c
# (the whole server, with the zone store: the test has dns_repl_sub.c in itself)
TEST_REPL_SUB_SRCS = $(SERVER_STATE_SRCS:src/server/xfr/dns_repl_sub.c=tests/test_repl_sub.c) src/server/core/dns_server_core.c $(ENGINE_SNAPSHOT_SRCS) $(TEST_SYSLOG_QUIET)
TEST_HASH_SRCS = tests/test_hash_table.c $(ENGINE_SNAPSHOT_SRCS) $(PEER_LINK_SRCS) $(TEST_SYSLOG_QUIET)
TEST_EPOCH_RCU_SRCS = tests/test_epoch_rcu.c src/server/core/dns_epoch_rcu.c $(TEST_SYSLOG_QUIET)
TEST_DNSTAP_SRCS = tests/test_dnstap_engine.c src/server/core/dns_dnstap.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(TEST_SYSLOG_QUIET)
TEST_EDNS_ECS_SRCS = tests/test_edns_ecs_engine.c src/server/query/dns_edns_ecs.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_RFC_VECTORS_SRCS = tests/test_rfc_vectors.c src/server/query/dns_edns_ecs.c src/server/query/dns_rrl.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_DYN_UPDATE_SRCS = tests/test_dynamic_update_engine.c src/tls/tls_peer.c $(UPDATE_SRCS) $(RESP_CONF_SRCS) $(RCU_SRCS) $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c $(SERVER_EXT_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_AXFR_IXFR_SRCS = tests/test_axfr_ixfr_engine.c $(PDNS_XFR_DEPS) $(TEST_SYSLOG_QUIET)
TEST_RRL_SRCS = tests/test_rrl_engine.c src/server/query/dns_rrl.c $(CONF_ZFIRST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_QUERY_EXP_SRCS = tests/test_query_engine_expanded.c $(ENGINE_TEST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DNSSECPROOFS_SRCS = tests/test_dnssec_proofs.c $(ENGINE_TEST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DELEG_SRCS = tests/test_deleg.c src/lib/dns_cidr.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c $(TEST_SYSLOG_QUIET)
TEST_QEPROTO_SRCS = tests/test_query_engine_protocol.c $(ENGINE_TEST_SRCS) $(TEST_SYSLOG_QUIET)
RESPONSE_CACHE_TEST_SRCS = tests/test_response_cache.c $(ENGINE_TEST_SRCS)
VULN_TEST_SRCS = tests/test_vulnerability_fixes.c $(ENGINE_TEST_SRCS)

TEST_CATALOG_SRCS = tests/test_catalog_zone_engine.c src/server/xfr/dns_catalog_zone.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c $(WIRE_SRCS) src/server/query/dns_edns_resp.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(RCU_SRCS) $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c src/server/core/dns_dnstap.c src/server/query/dns_edns_ecs.c $(UPDATE_SRCS) src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_SANDBOX_SRCS = tests/test_snapshot_sandbox_engine.c $(ENGINE_SANDBOX_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DAG_ITER_SRCS = tests/test_dag_iter.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DAGFORMAT_SRCS = tests/test_dag_format.c $(DAG_MOD_SRCS) $(DAG_TEST_LIB_SRCS) $(TEST_SYSLOG_QUIET)
TEST_COV_SWEEP_SRCS = tests/test_coverage_sweep.c $(ENGINE_TEST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_COV_SWEEP_NET_SRCS = tests/test_coverage_sweep_net.c $(DAG_MOD_SRCS) $(DAG_TEST_LIB_SRCS) $(TEST_SYSLOG_QUIET)
TEST_COV_SWEEP_TOOLS_SRCS = tests/test_coverage_sweep_tools.c tests/test_coverage_sweep_karictl_main.c tools/admin/karictl_report.c tools/admin/karictl_remote.c $(CONF_ZFIRST_SRCS) $(CHECK_SRCS) $(TEST_SYSLOG_QUIET)
TEST_COV_SWEEP_DAG_SRCS = tests/test_coverage_sweep_dag.c $(DAG_MOD_SRCS) $(DAG_TEST_LIB_SRCS) $(TEST_SYSLOG_QUIET)
TEST_DAGREASM_SRCS = tests/test_dag_reassembly.c tools/dag/dag_pcap_l4.c tools/dag/dag_tcp_reassembly.c $(TEST_SYSLOG_QUIET)
TEST_DAG_TOOLS_SRCS = tests/test_dag_tools.c tools/common/dq_plat.c tools/common/dq_close.c tools/dag/dag_tcp_reassembly.c tools/dag/dag_pcap_l4.c tools/dag/dag_tsig_client.c tools/dag/dag_replay.c tools/dag/dag_plus_opts.c tools/common/dnstap_decode.c tools/dag/dag_transport.c tools/dag/dag_http.c tools/dag/dag_tls.c tools/dag/dag_send.c tools/dag/dag_xfr_scan.c src/lib/dns_zone_parser.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_tinydns_parser.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c $(TEST_SYSLOG_QUIET)
TEST_SERVER_CORE_SRCS = tests/test_server_core.c src/server/core/dns_server_core.c $(SERVER_STATE_SRCS) $(ENGINE_SNAPSHOT_SRCS) $(TEST_SYSLOG_QUIET)

FI_WRAP_LDFLAGS  = -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=strdup -Wl,--wrap=strndup -Wl,--wrap=posix_memalign
FI_WRAP_LDFLAGS += -Wl,--wrap=open -Wl,--wrap=openat -Wl,--wrap=fopen -Wl,--wrap=read -Wl,--wrap=write -Wl,--wrap=send -Wl,--wrap=sendto -Wl,--wrap=recv -Wl,--wrap=recvfrom
FI_WRAP_LDFLAGS += -Wl,--wrap=close -Wl,--wrap=pipe -Wl,--wrap=fork -Wl,--wrap=execv -Wl,--wrap=execvp -Wl,--wrap=execve
FI_WRAP_LDFLAGS += -Wl,--wrap=socket -Wl,--wrap=bind -Wl,--wrap=listen -Wl,--wrap=accept -Wl,--wrap=connect -Wl,--wrap=getsockname
FI_WRAP_LDFLAGS += -Wl,--wrap=fcntl -Wl,--wrap=setsockopt -Wl,--wrap=kevent -Wl,--wrap=poll -Wl,--wrap=select
FI_WRAP_LDFLAGS += -Wl,--wrap=rename -Wl,--wrap=mkdir -Wl,--wrap=getaddrinfo -Wl,--wrap=pthread_create
FI_WRAP_LDFLAGS += -Wl,--wrap=time -Wl,--wrap=clock_gettime -Wl,--wrap=gettimeofday
FI_WRAP_SSL_LDFLAGS = -Wl,--wrap=SSL_CTX_new -Wl,--wrap=SSL_connect -Wl,--wrap=SSL_read -Wl,--wrap=SSL_write

FI_COMMON_SRCS = tests/fi/kari_fi.c

TEST_FI_PARSERS_SRCS = tests/test_fi_parsers.c $(FI_COMMON_SRCS) $(CONF_ZFIRST_SRCS) $(TEST_SYSLOG_QUIET)
TEST_FI_WIRE_SRCS = tests/test_fi_wire.c $(FI_COMMON_SRCS) $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c $(TEST_SYSLOG_QUIET)
TEST_FI_SNAPSHOT_SRCS = tests/test_fi_snapshot.c $(FI_COMMON_SRCS) $(ENGINE_SANDBOX_SRCS) $(TEST_SYSLOG_QUIET)
TEST_FI_XFR_SRCS = tests/test_fi_xfr.c $(FI_COMMON_SRCS) $(PDNS_XFR_DEPS) $(TEST_SYSLOG_QUIET)
TEST_FI_MISC_SRCS = tests/test_fi_misc.c $(FI_COMMON_SRCS) $(UPDATE_SRCS) $(SERVER_EXT_SRCS) $(RESP_CONF_SRCS) $(RCU_SRCS) $(QUERY_ENGINE_SRCS) src/server/query/dns_rrl.c src/server/core/dns_priv_sandbox.c src/server/xfr/dns_axfr_ixfr.c src/server/xfr/dns_peer.c $(PEER_LINK_SRCS) src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)
TEST_FI_DAG_SRCS = tests/test_fi_dag.c $(FI_COMMON_SRCS) $(DAG_MOD_SRCS) $(DAG_TEST_LIB_SRCS) $(TEST_SYSLOG_QUIET)

test_db_stream: $(TEST_DBSTREAM_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DBSTREAM_SRCS) -o test_db_stream $(LDFLAGS) -lcrypto

db_stream_test: test_db_stream
	./test_db_stream

test_db_registry: $(TEST_DB_REGISTRY_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_REGISTRY_SRCS) -o test_db_registry $(LDFLAGS) -lcrypto -lpthread -lm

db_registry_test: test_db_registry
	./test_db_registry

test_zone_dir: $(TEST_ZONE_DIR_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ZONE_DIR_SRCS) -o test_zone_dir $(LDFLAGS) -lcrypto -lpthread -lm

zone_dir_test: test_zone_dir
	./test_zone_dir

# D1a: the concurrent directory test is also run under ThreadSanitizer (tests/run_rcu_tsan_test.sh)
test_zone_dir-tsan: $(TEST_ZONE_DIR_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ZONE_DIR_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# D1a milestone 2: the park table, the wake rings and the fetch rings (src/server/core/dns_park.c)
TEST_PARK_SRCS = tests/test_park.c src/server/core/dns_park.c $(TEST_SYSLOG_QUIET)

test_park: $(TEST_PARK_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PARK_SRCS) -o test_park $(LDFLAGS) -lpthread

park_test: test_park
	./test_park

# 0.7 WP1: the zone store (src/server/store/dns_store.c; the redo journal, the name index, the segments).  The kill -9 loop of the test forks, so the
# TSan variant runs it with fewer iterations.  KARIDNS_STORE_BIG=1 adds the 1M-zone run, KARIDNS_STORE_KILL_ITERS sets the loop (200).
TEST_STORE_SRCS = tests/test_store.c src/server/store/dns_store.c src/server/core/dns_epoch_rcu.c $(TEST_SYSLOG_QUIET)

.PHONY: store_test
test_store: $(TEST_STORE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_STORE_SRCS) -o test_store $(LDFLAGS) -lpthread

store_test: test_store
	./test_store

test_store-tsan: $(TEST_STORE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_STORE_SRCS) -o $@ $(TSAN_LDFLAGS) -lpthread

test_store-asan: $(TEST_STORE_SRCS:.c=.uta.o)
	$(CC) $(TEST_STORE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lpthread

# 0.7 WP5: `karictl store` - the attach counters and the report (src/server/store/dns_store_status.c)
TEST_STORE_STATUS_SRCS = tests/test_store_status.c src/server/store/dns_store_status.c src/server/store/dns_store.c src/server/core/dns_epoch_rcu.c src/lib/dns_mem_advice.c src/lib/dns_json.c $(TEST_SYSLOG_QUIET)

.PHONY: store_status_test
test_store_status: $(TEST_STORE_STATUS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_STORE_STATUS_SRCS) -o test_store_status $(LDFLAGS) -lpthread

store_status_test: test_store_status
	./test_store_status

test_store_status-asan: $(TEST_STORE_STATUS_SRCS:.c=.uta.o)
	$(CC) $(TEST_STORE_STATUS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lpthread

# the stand-in for the Backend on both streams of the loader (tests/run_db_fetch_test.sh)
FETCH_BACKEND_SRCS = tests/db/fetch_backend.c src/db/dns_db_stream.c $(DNS_LIB_SRCS)

fetch_backend: $(FETCH_BACKEND_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(FETCH_BACKEND_SRCS) -o fetch_backend $(LDFLAGS) -lcrypto -lpthread -lm

# a loader that sends bad zone images and bad streams (tests/run_db_hostile_loader_test.sh, tests/run_db_loader_lifecycle_test.sh); 0.7 M3: the images are made with the zone parser and
# zone_image_freeze() (tests/db/zimg_msgs.h), the framing is written by hand
FAKE_DBLOADER_SRCS = tests/db/fake_dbloader.c src/db/dns_db_stream.c $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_cidr.c src/zone/dns_zone_image.c

fake_dbloader: $(FAKE_DBLOADER_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(FAKE_DBLOADER_SRCS) -o fake_dbloader $(LDFLAGS) -lcrypto -lpthread -lm

test_park-tsan: $(TEST_PARK_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PARK_SRCS) -o $@ $(TSAN_LDFLAGS) -lpthread

# the Backend side of the fetch stream: the real ingest thread, the test is the loader (needs the whole server core, like test_server_core)
TEST_DB_FETCH_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_db_fetch.c)

test_db_fetch: $(TEST_DB_FETCH_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_FETCH_SRCS) -o test_db_fetch $(LDFLAGS) -lcrypto -lpthread -lm

db_fetch_test: test_db_fetch
	./test_db_fetch

test_db_fetch-tsan: $(TEST_DB_FETCH_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_FETCH_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# 0.7 store S2: the zone store in the server (write-through, attach, accounting; MAP and COPY in two processes)
TEST_DB_STORE_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_db_store.c)
DB_STORE_WRAP_LDFLAGS = -Wl,--wrap=calloc -Wl,--wrap=clock_gettime -Wl,--wrap=pthread_cond_timedwait -Wl,--wrap=kevent -Wl,--wrap=fsync -Wl,--wrap=pwrite -Wl,--wrap=pwritev -Wl,--wrap=pread -Wl,--wrap=posix_fallocate -Wl,--wrap=ftruncate -Wl,--wrap=renameat -Wl,--wrap=unlinkat

test_db_store: $(TEST_DB_STORE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_STORE_SRCS) -o test_db_store $(LDFLAGS) $(DB_STORE_WRAP_LDFLAGS) -lcrypto -lpthread -lm

db_store_test: test_db_store
	./test_db_store

test_db_store-tsan: $(TEST_DB_STORE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_STORE_SRCS) -o $@ $(TSAN_LDFLAGS) $(DB_STORE_WRAP_LDFLAGS) -lcrypto -lpthread -lm

# 0.7: the secondaries' copies in the zone store (src/server/store/dns_xfr_store.c, src/server/store/dns_xfr_state.c); the same objects as test_db_store
TEST_XFR_STORE_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_xfr_store.c)
test_xfr_store: $(TEST_XFR_STORE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_XFR_STORE_SRCS) -o test_xfr_store $(LDFLAGS) -lcrypto -lpthread -lm

xfr_store_test: test_xfr_store
	./test_xfr_store

test_xfr_store-tsan: $(TEST_XFR_STORE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_XFR_STORE_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

test_response_cache-tsan: $(RESPONSE_CACHE_TEST_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(RESPONSE_CACHE_TEST_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# the server core unit test (the logger threads, the transfer dispatch) under ThreadSanitizer (tests/run_rcu_tsan_test.sh part 1c)
test_server_core-tsan: $(TEST_SERVER_CORE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_SERVER_CORE_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# the zone directory registry, the stream reader and the PowerDNS reader also run under ThreadSanitizer (tests/run_rcu_tsan_test.sh part 1c)
test_db_registry-tsan: $(TEST_DB_REGISTRY_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_REGISTRY_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

test_db_stream-tsan: $(TEST_DBSTREAM_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DBSTREAM_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

test_pdns_reader-tsan: $(TEST_PDNS_READER_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PDNS_READER_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# a worker parks a UDP query for a zone that is not in memory and answers it later (udp_one(), park_service() of src/server/core/dns_server_core.c)
TEST_PARK_WORKER_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_park_worker.c)

test_park_worker: $(TEST_PARK_WORKER_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PARK_WORKER_SRCS) -o test_park_worker $(LDFLAGS) -lcrypto -lpthread -lm

park_worker_test: test_park_worker
	./test_park_worker

test_park_worker-tsan: $(TEST_PARK_WORKER_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PARK_WORKER_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

test_pdns_reader: $(TEST_PDNS_READER_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PDNS_READER_SRCS) -o test_pdns_reader $(LDFLAGS) -lcrypto -lpthread -lm

pdns_reader_test: test_pdns_reader
	./test_pdns_reader

test_presigned: $(TEST_PRESIGNED_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PRESIGNED_SRCS) -o test_presigned $(LDFLAGS) -lcrypto -lpthread -lm

presigned_test: test_presigned
	./test_presigned

test_zone_text: $(TEST_ZONE_TEXT_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ZONE_TEXT_SRCS) -o test_zone_text $(LDFLAGS) -lcrypto -lpthread -lm

zone_text_test: test_zone_text
	./test_zone_text

test_db_supervisor: $(TEST_DB_SUPERVISOR_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_SUPERVISOR_SRCS) -o test_db_supervisor $(LDFLAGS) -lcrypto -lpthread -lm

db_supervisor_test: test_db_supervisor
	./test_db_supervisor

# 0.8 A3: the helper programs of the manager; the program that is started is the test binary itself
TEST_CHILD_SUP_SRCS = tests/test_child_sup.c src/server/core/dns_child_sup.c src/server/core/dns_child_log.c src/server/core/dns_priv_sandbox.c $(CONF_SRCS)
test_child_sup: $(TEST_CHILD_SUP_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CHILD_SUP_SRCS) -o test_child_sup $(LDFLAGS) -lcrypto -lpthread -lm

test_child_sup-tsan: $(TEST_CHILD_SUP_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CHILD_SUP_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

child_sup_test: test_child_sup
	./test_child_sup

# karidns with a helper that only tests/run_child_sup_test.sh has: it registers itself (a constructor), main() knows nothing of it
karidns-childtest: $(OBJS) tests/child_sup_server.c
	$(CC_DEPS) $(CFLAGS) $(OBJS) tests/child_sup_server.c -o $@ $(LDFLAGS) -lcrypto

# 0.6.2: the checks of the manager <-> Backend plugin messages (src/server/core/dns_plugin_msg.c)
TEST_PLUGIN_MSG_SRCS = tests/test_plugin_msg.c src/server/core/dns_plugin_msg.c src/server/core/dns_log_state.c $(TEST_SYSLOG_QUIET)
test_plugin_msg: $(TEST_PLUGIN_MSG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_PLUGIN_MSG_SRCS) -o test_plugin_msg $(LDFLAGS)

plugin_msg_test: test_plugin_msg
	./test_plugin_msg

# 0.8 A4 / B4: the crash record and the restart after a crash (src/server/core/dns_crash_record.c, dns_restart.c); -pthread: the test crashes in threads
TEST_CRASH_RECORD_SRCS = tests/test_crash_record.c src/server/core/dns_crash_record.c src/server/core/dns_restart.c $(TEST_SYSLOG_QUIET)
test_crash_record: $(TEST_CRASH_RECORD_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CRASH_RECORD_SRCS) -o test_crash_record $(LDFLAGS) -pthread

crash_record_test: test_crash_record
	./test_crash_record

# test importer: zone file -> SQL for the PowerDNS 5.1 schema (beta design 8.2); built for tests, not installed
ZONE2SQL_TARGET = tests/db/zone2sql
ZONE2SQL_SRCS = tests/db/zone2sql.c tests/db/zone2sql_lib.c src/zoneio/dns_zone_rows.c src/db/dns_presigned.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c

zone2sql: $(ZONE2SQL_TARGET)

$(ZONE2SQL_TARGET): $(ZONE2SQL_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(ZONE2SQL_SRCS) -o $@ $(LDFLAGS) -lcrypto

# reference stream for tests/run_db_dump_test.sh: zone files -> KDB1 exactly as the dump of the imported database must be
ZONE2KDB_TARGET = tests/db/zone2kdb
ZONE2KDB_SRCS = tests/db/zone2kdb.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c

zone2kdb: $(ZONE2KDB_TARGET)

$(ZONE2KDB_TARGET): $(ZONE2KDB_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(ZONE2KDB_SRCS) -o $@ $(LDFLAGS) -lcrypto

# --- karidns-dbloader (beta design 1.6, D3) ------------------------------------------------------------------------
# DB_DRIVERS: any subset of "sqlite3 postgresql" (the packages of design 1.6 differ only in this binary).  Each driver
# is compiled only when listed (-DKARIDNS_DB_SQLITE3 / -DKARIDNS_DB_POSTGRESQL) and links its library:
#   make karidns-dbloader DB_DRIVERS="sqlite3"
#   make karidns-dbloader-tsan                      the same loader under ThreadSanitizer (loader-threads > 1; the TSan runs of the DB
#                                                   tests use it with `loader-path` and KARIDNS=./karidns-tsan)
# The default for development builds is sqlite3.  FreeBSD: databases/sqlite3 (/usr/local/include, /usr/local/lib, already
# in CFLAGS / LDFLAGS); Debian / Ubuntu: libsqlite3-dev.  postgresql: see DBPG_* below.
# The server and the tools never link a database library.
DB_DRIVERS ?= sqlite3
# postgresql (B10): libpq, found with pkg-config, else pg_config (FreeBSD: databases/postgresqlNN-client, which installs
# pg_config; Debian / Ubuntu: libpq-dev).  DBPG_HAVE is empty when neither finds it.
DBPG_HAVE_PROBE != { pkg-config --exists libpq || pg_config --version; } >/dev/null 2>&1 && echo yes || true
DBPG_HAVE ?= $(DBPG_HAVE_PROBE)
DBPG_CFLAGS_PROBE != pkg-config --cflags libpq 2>/dev/null || { d=$$(pg_config --includedir 2>/dev/null) && printf -- '-I%s' "$$d"; } || true
DBPG_CFLAGS ?= $(DBPG_CFLAGS_PROBE)
DBPG_LIBS_PROBE != pkg-config --libs libpq 2>/dev/null || { d=$$(pg_config --libdir 2>/dev/null) && printf -- '-L%s -lpq' "$$d"; } || printf -- '-lpq'
DBPG_LIBS ?= $(DBPG_LIBS_PROBE)
DBLOADER_DRV_SRCS != for d in $(DB_DRIVERS); do case $$d in sqlite3) printf 'src/db/dns_db_sqlite3.c ' ;; postgresql) printf 'src/db/dns_db_pgsql.c ' ;; esac; done
DBLOADER_DRV_CFLAGS != for d in $(DB_DRIVERS); do case $$d in sqlite3) printf -- '-DKARIDNS_DB_SQLITE3 ' ;; postgresql) printf -- '-DKARIDNS_DB_POSTGRESQL $(DBPG_CFLAGS) ' ;; esac; done
DBLOADER_DRV_LIBS != for d in $(DB_DRIVERS); do case $$d in sqlite3) printf -- '-lsqlite3 ' ;; postgresql) printf -- '$(DBPG_LIBS) ' ;; esac; done
# what the unit tests of the SQLite3 driver need (they never use another driver)
DBSQ_CFLAGS != case " $(DB_DRIVERS) " in *" sqlite3 "*) printf -- '-DKARIDNS_DB_SQLITE3' ;; esac
DBSQ_LIBS != case " $(DB_DRIVERS) " in *" sqlite3 "*) printf -- '-lsqlite3' ;; esac
DBLOADER_TARGET = karidns-dbloader
DBLOADER_SRCS = src/db/karidns_dbloader.c $(PDNS_DB_SRCS) src/db/dns_db_checkproto.c src/zone/dns_zone_lint.c src/zone/dns_zone_canon.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c $(DBLOADER_DRV_SRCS)

# The drivers a loader is built with are part of what it is made from: a stamp file named after DB_DRIVERS and the flags it gives (cksum of
# them) is a prerequisite of every program that links a driver.  Its rule runs the check of the driver list (an unknown or empty list, libpq
# missing), then removes the stamps of other lists and the programs built with them (DBLOADER_DRV_BINS), so they are linked again for the
# list asked for, also when one goes back to an earlier list (a time stamp would not do: make may run twice in one second); with the same list
# a second make links nothing.  The sum is of the words (echo unquoted): pkg-config ends its flags with a blank that configure does not keep,
# and config.mk must give the same stamp as the probes (tests/run_configure_test.sh).  (Before, these programs had the
# phony dbloader-check-drivers as a prerequisite and were linked by every make.)  GNU make 3.81 (no !=) gets the name with an empty sum.
DBLOADER_DRV_SUM != set -f; echo $(DB_DRIVERS) / $(DBLOADER_DRV_CFLAGS) / $(DBLOADER_DRV_LIBS) | cksum | sed 's/ .*//'
DBLOADER_DRV_STAMP = dbloader-drivers-$(DBLOADER_DRV_SUM).stamp
DBLOADER_DRV_BINS = karidns-dbloader karidns-dbloader-tsan karidns-dbloader-asan karidns-dbloader-evict karidns-zone karidns-zone-asan
DBLOADER_CHECK_DRIVERS = set -e; if [ -z "$(DB_DRIVERS)" ]; then echo "make: DB_DRIVERS is empty: nothing to build (use DB_DRIVERS=sqlite3)" >&2; exit 1; fi; \
	for d in $(DB_DRIVERS); do case $$d in \
	  sqlite3) ;; \
	  postgresql) if [ -z "$(DBPG_HAVE)" ]; then echo "make: the postgresql driver needs libpq (pkg-config libpq or pg_config were not found)" >&2; exit 1; fi ;; \
	  *) echo "make: unknown driver '$$d' in DB_DRIVERS (sqlite3 postgresql)" >&2; exit 1 ;; \
	esac; done

dbloader-check-drivers:
	@$(DBLOADER_CHECK_DRIVERS)

$(DBLOADER_DRV_STAMP):
	@$(DBLOADER_CHECK_DRIVERS); rm -f dbloader-drivers-*.stamp $(DBLOADER_DRV_BINS); printf '%s\n' '$(DB_DRIVERS)' > $@

karidns-dbloader: $(DBLOADER_DRV_STAMP) $(DBLOADER_SRCS)
	$(CC_DEPS) $(CFLAGS) $(DBLOADER_DRV_CFLAGS) -I. $(DBLOADER_SRCS) -o $(DBLOADER_TARGET) $(LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS)

# B7a (carried over from B6b): the loader under ThreadSanitizer, same flags as karidns-tsan
karidns-dbloader-tsan: $(DBLOADER_DRV_STAMP) $(DBLOADER_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) $(DBLOADER_DRV_CFLAGS) -I. $(DBLOADER_SRCS) -o karidns-dbloader-tsan $(LDFLAGS) $(TSAN_LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS)

# B12: the loader under AddressSanitizer / UBSan (the check mode reads hostile database content; the shell tests of karicheck db run it
# with LOADER=./karidns-dbloader-asan KC=./karicheck-asan)
karidns-dbloader-asan: $(DBLOADER_DRV_STAMP) $(DBLOADER_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(DBLOADER_DRV_CFLAGS) -I. $(DBLOADER_SRCS) -o karidns-dbloader-asan $(LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS)

# 0.7 first-fill latency: the loader with the TEST-ONLY switches (-DKARIDNS_TEST_EVICT, as karidns-evict; ASan / UBSan): KARIDNS_TEST_FETCH_DELAY_MS, a slow database
# (tests/run_db_firstfill_latency_test.sh).  Never installed; the instrumented loader of `make coverage` has the switches too.
karidns-dbloader-evict: $(DBLOADER_DRV_STAMP) $(DBLOADER_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) -DKARIDNS_TEST_EVICT $(DBLOADER_DRV_CFLAGS) -I. $(DBLOADER_SRCS) -o karidns-dbloader-evict $(LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS)

# 0.6.0 karidns-zone (docs/karidns-zone.md): the command line of the ZoneImporter / ZoneExporter.  It links the DB drivers of DB_DRIVERS like
# karidns-dbloader and runs as an ordinary user.  make karidns-zone DB_DRIVERS="sqlite3 postgresql"
KARIDNS_ZONE_TARGET = karidns-zone
KARIDNS_ZONE_SRCS = tools/admin/karidns_zone.c tools/common/dag_idn.c src/zoneio/dns_zone_import.c src/zoneio/dns_zone_changes.c src/zoneio/dns_zone_render.c src/zoneio/dns_zone_export.c src/zoneio/dns_zone_msg.c src/zoneio/dns_zone_text.c src/zoneio/dns_zone_rows.c $(PDNS_DB_SRCS) src/zone/dns_zone_lint.c src/zone/dns_zone_canon.c src/config/dns_config_parser.c src/config/dns_tsig_acl.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c $(DBLOADER_DRV_SRCS)
KARIDNS_ZONE_HDRS = tools/common/dag_idn.h src/db/dns_db_driver.h src/zoneio/dns_zone_import.h src/zoneio/dns_zone_changes.h src/zoneio/dns_zone_render.h src/zoneio/dns_zone_export.h src/zoneio/dns_zone_msg.h src/zoneio/dns_zone_text.h src/zoneio/dns_zone_rows.h src/zone/dns_zone_lint.h src/lib/dns_diag.h src/lib/dns_diag_codes.h

karidns-zone: $(DBLOADER_DRV_STAMP) $(KARIDNS_ZONE_SRCS) $(KARIDNS_ZONE_HDRS)
	$(CC_DEPS) $(CFLAGS) $(DBLOADER_DRV_CFLAGS) -I. $(KARIDNS_ZONE_SRCS) -o $(KARIDNS_ZONE_TARGET) $(LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS) $(IDN_LDFLAGS)

# the tool under AddressSanitizer / UBSan (tests/run_karidns_zone_test.sh with ZONE=./karidns-zone-asan)
karidns-zone-asan: $(DBLOADER_DRV_STAMP) $(KARIDNS_ZONE_SRCS) $(KARIDNS_ZONE_HDRS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(IDN_CFLAGS) $(DBLOADER_DRV_CFLAGS) -I. $(KARIDNS_ZONE_SRCS) -o karidns-zone-asan $(LDFLAGS) -pthread -lcrypto $(DBLOADER_DRV_LIBS) $(IDN_LDFLAGS)

TEST_DB_SQLITE3_SRCS = tests/test_db_sqlite3.c src/db/dns_db_sqlite3.c $(PDNS_DB_SRCS) src/db/dns_db_checkproto.c src/zone/dns_zone_lint.c src/zone/dns_zone_canon.c src/lib/dns_diag.c $(WIRE_SRCS) src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_cidr.c src/zone/dns_zone_image.c $(TEST_SYSLOG_QUIET)

test_db_sqlite3: $(TEST_DB_SQLITE3_SRCS) src/db/karidns_dbloader.c src/db/dns_db_driver.h
	$(CC_DEPS) $(CFLAGS) $(DBSQ_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_SQLITE3_SRCS) -o test_db_sqlite3 $(LDFLAGS) -lcrypto -lpthread -lm $(DBSQ_LIBS)

db_sqlite3_test: test_db_sqlite3
	./test_db_sqlite3 tests/db

# B10: the unit test of the PostgreSQL driver includes the driver source (it tests static helpers too).  Without libpq nothing
# is built and the test reports SKIP; without a reachable server the binary reports SKIP (KARIDNS_TEST_PG, tests/db/pg_lib.sh).
TEST_DB_PGSQL_SRCS = tests/test_db_pgsql.c $(TEST_SYSLOG_QUIET)

test_db_pgsql: $(TEST_DB_PGSQL_SRCS) src/db/dns_db_pgsql.c src/db/dns_db_driver.h
	@if [ -z "$(DBPG_HAVE)" ]; then echo "SKIP: libpq is not installed (test_db_pgsql is not built)"; rm -f test_db_pgsql; exit 0; fi; \
	echo "$(CC) ... tests/test_db_pgsql.c -o test_db_pgsql"; \
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_DB_POSTGRESQL $(DBPG_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DB_PGSQL_SRCS) -o test_db_pgsql $(LDFLAGS) $(DBPG_LIBS)

db_pgsql_test: test_db_pgsql
	@if [ -x ./test_db_pgsql ]; then ./test_db_pgsql tests/db; else echo "SKIP: test_db_pgsql is not built (no libpq)"; fi

# 0.6.0 ZoneImporter / ZoneExporter (src/zoneio/dns_zone_import.c, src/zoneio/dns_zone_export.c): the import and export core on SQLite3 (always) and PostgreSQL (when
# the build has the driver and KARIDNS_TEST_PG names a server; SKIP otherwise).  DB_DRIVERS decides which drivers are compiled in.
test_zone_import: $(TEST_ZONE_IMPORT_BASE) $(DBLOADER_DRV_SRCS) src/db/dns_db_driver.h src/zoneio/dns_zone_import.h src/zoneio/dns_zone_export.h src/zoneio/dns_zone_msg.h
	$(CC_DEPS) $(CFLAGS) $(DBLOADER_DRV_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ZONE_IMPORT_BASE) $(DBLOADER_DRV_SRCS) -o test_zone_import $(LDFLAGS) -lcrypto -lpthread -lm $(DBLOADER_DRV_LIBS)

zone_import_test: test_zone_import
	./test_zone_import tests/db

test_cidr: $(TEST_CIDR_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CIDR_SRCS) -o test_cidr $(LDFLAGS) -lcrypto

cidr_test: test_cidr
	./test_cidr

test_tinydns_parser: $(TEST_TINYDNS_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_TINYDNS_SRCS) -o test_tinydns_parser $(LDFLAGS) -lcrypto

tinydns_test: test_tinydns_parser
	./test_tinydns_parser

tinydns_timestamp_test: $(TARGET) $(DAG_TARGET) karicheck
	sh tests/run_tinydns_timestamp_test.sh

tinydns_location_test: $(TARGET) $(DAG_TARGET) karicheck
	sh tests/run_tinydns_location_test.sh

bind_ecs_subnet_test: $(TARGET) $(DAG_TARGET) karicheck
	sh tests/run_bind_ecs_subnet_test.sh

extended_axfr_test: $(TARGET) $(DAG_TARGET) $(KARICTL_TARGET) karicheck
	sh tests/run_extended_axfr_test.sh

test_asan_overflow: $(TEST_ASAN_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ASAN_SRCS) -o test_asan_overflow $(LDFLAGS) -lcrypto

asan_test: test_asan_overflow
	./test_asan_overflow

test_conf_include: $(TEST_CONF_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CONF_SRCS) -o test_conf_include $(LDFLAGS) -lcrypto

include_test: test_conf_include
	./test_conf_include

test_config_directives: $(TEST_CONFDIR_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CONFDIR_SRCS) -o test_config_directives $(LDFLAGS) -lcrypto

config_directives_test: test_config_directives
	./test_config_directives

test_dns_diag: $(TEST_DNSDIAG_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_DNSDIAG_SRCS) -o test_dns_diag $(LDFLAGS)

dns_diag_test: test_dns_diag
	./test_dns_diag

TEST_MEMADV_SRCS = tests/test_mem_advice.c src/lib/dns_mem_advice.c $(TEST_SYSLOG_QUIET)

test_mem_advice: $(TEST_MEMADV_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_MEMADV_SRCS) -o test_mem_advice $(LDFLAGS)

mem_advice_test: test_mem_advice
	./test_mem_advice

# 0.8 B4: the anonymizer and the secret redactor of karictl support-report
TEST_KARICTL_REPORT_SRCS = tests/test_karictl_report.c tools/admin/karictl_report.c

test_karictl_report: $(TEST_KARICTL_REPORT_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_KARICTL_REPORT_SRCS) -o test_karictl_report $(LDFLAGS)

karictl_report_test: test_karictl_report
	./test_karictl_report

# 0.8 B4: the table of the error codes of the server's log (tests/check_error_codes.pl compares it with src/ and docs/errors.md)
TEST_ERROR_CODES_SRCS = tests/test_error_codes.c

test_error_codes: $(TEST_ERROR_CODES_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ERROR_CODES_SRCS) -o test_error_codes $(LDFLAGS)

error_codes_test: test_error_codes
	./test_error_codes

# 0.7: src/lib/dns_said_once.h (the "once a minute" lines), also under ThreadSanitizer (tests/run_rcu_tsan_units_test.sh)
TEST_SAID_ONCE_SRCS = tests/test_said_once.c

test_said_once: $(TEST_SAID_ONCE_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_SAID_ONCE_SRCS) -o test_said_once $(LDFLAGS) -lpthread

said_once_test: test_said_once
	./test_said_once

test_said_once-tsan: $(TEST_SAID_ONCE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -I. $(TEST_SAID_ONCE_SRCS) -o $@ $(TSAN_LDFLAGS) -lpthread

test_acl_match: $(TEST_ACLM_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ACLM_SRCS) -o test_acl_match $(LDFLAGS) -lcrypto

acl_match_test: test_acl_match
	./test_acl_match

test_listen_on: $(TEST_LISTEN_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_LISTEN_SRCS) -o test_listen_on $(LDFLAGS) -lcrypto

listen_on_test: test_listen_on
	./test_listen_on

test_xfr_opts: $(TEST_XFROPTS_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_XFROPTS_SRCS) -o test_xfr_opts $(LDFLAGS) -lcrypto

xfr_opts_test: test_xfr_opts
	./test_xfr_opts

test_server_stmt: $(TEST_SRVSTMT_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_SRVSTMT_SRCS) -o test_server_stmt $(LDFLAGS) -lcrypto

server_stmt_test: test_server_stmt
	./test_server_stmt

test_wire_helpers: $(TEST_WIREHELP_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_WIREHELP_SRCS) -o test_wire_helpers $(LDFLAGS) -lcrypto

wire_helpers_test: test_wire_helpers
	./test_wire_helpers

test_zone_image: $(TEST_ZONEIMAGE_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ZONEIMAGE_SRCS) -o test_zone_image $(LDFLAGS) -Wl,--wrap=compare_canonical_name -lcrypto

zone_image_test: test_zone_image
	./test_zone_image

# seeds for fuzz_zone_image_validate: the images of tests/zones and of a few hand-made zones (tests/fuzz/generate_zone_image_corpus.c)
GEN_ZONE_IMAGE_CORPUS_SRCS = tests/fuzz/generate_zone_image_corpus.c src/zone/dns_zone_image.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
tests/fuzz/generate_zone_image_corpus: $(GEN_ZONE_IMAGE_CORPUS_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(GEN_ZONE_IMAGE_CORPUS_SRCS) -o $@ $(LDFLAGS) -lcrypto

test_zone_parser_paths: $(TEST_ZONEPATHS_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ZONEPATHS_SRCS) -o test_zone_parser_paths $(LDFLAGS) -lcrypto

zone_parser_paths_test: test_zone_parser_paths
	./test_zone_parser_paths

test_tinydns_paths: $(TEST_TINYPATHS_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_TINYPATHS_SRCS) -o test_tinydns_paths $(LDFLAGS) -lcrypto

tinydns_paths_test: test_tinydns_paths
	./test_tinydns_paths

test_sig0_sign: $(TEST_SIG0_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_SIG0_SRCS) -o test_sig0_sign $(LDFLAGS) -lcrypto

sig0_sign_test: test_sig0_sign
	./test_sig0_sign

TEST_DNSSEC_KEY_SRCS = tests/test_dnssec_key.c src/lib/dns_dnssec_key.c src/lib/dns_dnssec_alg.c
test_dnssec_key: $(TEST_DNSSEC_KEY_SRCS) tests/dnssec_kat.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_DNSSEC_KEY_SRCS) -o test_dnssec_key $(LDFLAGS) -lcrypto

dnssec_key_test: test_dnssec_key
	./test_dnssec_key

# 0.8 A3: the certificates of karidns-tls (tls_ctx.c, tls_msg.c), the manager's side of it (the test plays the program), the reload of the Backend, the padding of the answers
TEST_TLS_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_tls.c) src/tls/tls_ctx.c
test_tls: $(TEST_TLS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_SRCS) -o test_tls $(LDFLAGS) -lssl -lcrypto

test_tls-tsan: $(TEST_TLS_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lssl -lcrypto

tls_test: test_tls
	./test_tls

# 0.8 A3: the link between the Backend and karidns-tls, both sides without a process (states, deadlines, a model on the real code), and its bells and hostile peers with two processes
TLS_LINK_SRCS = src/tls/tls_ring.c src/tls/tls_conn.c src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/lib/dns_log_front.c
TEST_TLS_LINK_SRCS = tests/test_tls_link.c $(TLS_LINK_SRCS)
TEST_TLS_BELL_SRCS = tests/test_tls_bell.c $(TLS_LINK_SRCS)
test_tls_link: $(TEST_TLS_LINK_SRCS) tests/tls_link_model.h tests/tls_xfer_cases.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_LINK_SRCS) -o $@ $(LDFLAGS)

test_tls_bell: $(TEST_TLS_BELL_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_BELL_SRCS) -o $@ $(LDFLAGS) -lpthread

test_tls_bell-tsan: $(TEST_TLS_BELL_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_BELL_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lpthread

# 0.8 A3 PR 3: the places of karidns-tls --role client, both sides without TLS; every order of the steps in a model, and many threads
TEST_TLS_PEER_SRCS = tests/test_tls_peer.c src/tls/tls_ring.c src/tls/tls_msg.c src/tls/tls_peer.c src/server/core/dns_tls_link.c src/server/core/dns_tls_peer.c src/lib/dns_log_front.c
test_tls_peer: $(TEST_TLS_PEER_SRCS) tests/tls_place_model.h tests/tls_peer_rig.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_PEER_SRCS) -o $@ $(LDFLAGS) -lpthread

test_tls_peer-tsan: $(TEST_TLS_PEER_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_PEER_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lpthread

tls_peer_test: test_tls_peer
	./test_tls_peer

# ... and karidns-tls in that role with real TLS servers of every kind
TEST_TLS_CLIENT_SRCS = tests/test_tls_client.c $(TLS_LIB_SRCS) src/server/core/dns_tls_link.c src/server/core/dns_tls_peer.c src/lib/dns_log_front.c
test_tls_client: $(TEST_TLS_CLIENT_SRCS) $(TLS_HDRS) tests/tls_peer_rig.h tests/test_fork.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_CLIENT_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto -lpthread

test_tls_client-tsan: $(TEST_TLS_CLIENT_SRCS) $(TLS_HDRS) tests/tls_peer_rig.h tests/test_fork.h
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_CLIENT_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lssl -lcrypto -lpthread

tls_client_test: test_tls_client
	./test_tls_client

# 0.8 A3: karidns-tls with real TLS clients; the Backend is a thread with the real code of its side of the link
TEST_TLS_PROXY_SRCS = tests/test_tls_proxy.c $(TLS_SRCS) src/server/core/dns_tls_conn.c src/server/core/dns_tls_xfer.c src/lib/dns_log_front.c
test_tls_proxy: $(TEST_TLS_PROXY_SRCS) $(TLS_HDRS) tests/tls_test_certs.h tests/test_fork.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_PROXY_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto -lpthread

test_tls_proxy-tsan: $(TEST_TLS_PROXY_SRCS) $(TLS_HDRS) tests/tls_test_certs.h tests/test_fork.h
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_PROXY_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lssl -lcrypto -lpthread

# 0.8 A3: the thread kd-tls of the Backend with the query engine; the test plays the manager, karidns-tls, the ingest thread and the asynchronous threads
TEST_TLS_MSG_SRCS = $(TEST_SERVER_CORE_SRCS:tests/test_server_core.c=tests/test_tls_msg.c) src/tls/tls_conn.c src/tls/tls_peer.c
test_tls_msg: $(TEST_TLS_MSG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_MSG_SRCS) -o $@ $(LDFLAGS) -lcrypto -lpthread -lm

test_tls_msg-tsan: $(TEST_TLS_MSG_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_TLS_MSG_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

# 0.8: the queue of the dynamic updates; the test plays the query engine and the transports
TEST_UPDATE_QUEUE_SRCS = tests/test_update_queue.c src/server/core/dns_update_queue.c src/server/core/dns_epoch_rcu.c src/lib/dns_log_front.c
test_update_queue: $(TEST_UPDATE_QUEUE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_UPDATE_QUEUE_SRCS) -o $@ $(LDFLAGS) -lcrypto -lpthread

test_update_queue-tsan: $(TEST_UPDATE_QUEUE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_UPDATE_QUEUE_SRCS) -o $@ $(LDFLAGS) $(TSAN_LDFLAGS) -lcrypto -lpthread

update_queue_test: test_update_queue
	./test_update_queue

tls_msg_test: test_tls_msg
	./test_tls_msg

tls_proxy_test: test_tls_proxy
	./test_tls_proxy

tls_link_test: test_tls_link
	./test_tls_link

tls_bell_test: test_tls_bell
	./test_tls_bell

# every rule of the link has a test that fails without it: about 90 builds, some minutes (not a part of unit-tests)
tls_link_mutants_test:
	perl tests/tls_link_mutants.pl
# ... and every rule for the primaries and NOTIFY targets with `tls` (dns_peer.c, dns_notify.c, the configuration): 56 mutants, one after the other
peer_mutants_test:
	perl tests/peer_mutants.pl

TEST_CTL_WIRE_SRCS = tests/test_ctl_wire.c $(CTL_SRCS)
test_ctl_wire: $(TEST_CTL_WIRE_SRCS) tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_WIRE_SRCS) -o test_ctl_wire $(LDFLAGS) -lcrypto

ctl_wire_test: test_ctl_wire
	./test_ctl_wire

TEST_CTL_CRYPTO_SRCS = tests/test_ctl_crypto.c $(CTL_SRCS)
test_ctl_crypto: $(TEST_CTL_CRYPTO_SRCS) tests/ctl_test.h tests/ctl_acvp.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_CRYPTO_SRCS) -o test_ctl_crypto $(LDFLAGS) -lcrypto

ctl_crypto_test: test_ctl_crypto
	./test_ctl_crypto

TEST_CTL_PROTO_SRCS = tests/test_ctl_proto.c $(CTL_NOKEYS_SRCS)
test_ctl_proto: $(TEST_CTL_PROTO_SRCS) tests/ctl_test.h tests/ctl_world.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_PROTO_SRCS) -o test_ctl_proto $(LDFLAGS) -lcrypto

ctl_proto_test: test_ctl_proto
	./test_ctl_proto

TEST_CTL_TRANSPORT_SRCS = tests/test_ctl_transport.c $(CTL_SRCS)
test_ctl_transport: $(TEST_CTL_TRANSPORT_SRCS) tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_TRANSPORT_SRCS) -o test_ctl_transport $(LDFLAGS) -lcrypto

ctl_transport_test: test_ctl_transport
	./test_ctl_transport

# 0.8 B1: what goes to karidns-ctrl-tx, without a crypto library
TEST_CTL_TXREC_SRCS = tests/test_ctl_txrec.c $(CTL_TXREC_SRCS)
test_ctl_txrec: $(TEST_CTL_TXREC_SRCS) tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_TXREC_SRCS) -o test_ctl_txrec $(LDFLAGS)

ctl_txrec_test: test_ctl_txrec
	./test_ctl_txrec

# 0.8 B1: the frames between karidns-ctrl and the Backend, without a crypto library
TEST_CTL_KCW_SRCS = tests/test_ctl_kcw.c src/ctl/ctl_wire.c $(CTL_KCW_SRCS)
test_ctl_kcw: $(TEST_CTL_KCW_SRCS) src/ctl/ctl_kcw.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_KCW_SRCS) -o test_ctl_kcw $(LDFLAGS)

ctl_kcw_test: test_ctl_kcw
	./test_ctl_kcw

TEST_CTRL_FEED_SRCS = tests/test_ctrl_feed.c src/ctrld/ctrl_feed.c src/lib/dns_krm.c src/ctl/ctl_kcr.c src/ctl/ctl_wire.c
test_ctrl_feed: $(TEST_CTRL_FEED_SRCS) src/ctrld/ctrl_feed.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_FEED_SRCS) -o test_ctrl_feed $(LDFLAGS) -lcrypto

ctrl_feed_test: test_ctrl_feed
	./test_ctrl_feed

TEST_CTRL_AGES_SRCS = tests/test_ctrl_ages.c src/ctrld/ctrl_ages.c src/ctl/ctl_wire.c
test_ctrl_ages: $(TEST_CTRL_AGES_SRCS) src/ctrld/ctrl_ages.h src/ctl/ctl_age.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_AGES_SRCS) -o test_ctrl_ages $(LDFLAGS) -lcrypto

ctrl_ages_test: test_ctrl_ages
	./test_ctrl_ages

TEST_CTL_KCR_SRCS = tests/test_ctl_kcr.c src/ctl/ctl_kcr.c src/ctl/ctl_wire.c
test_ctl_kcr: $(TEST_CTL_KCR_SRCS) src/ctl/ctl_age.h src/ctl/ctl_kcr.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_KCR_SRCS) -o test_ctl_kcr $(LDFLAGS)

ctl_kcr_test: test_ctl_kcr
	./test_ctl_kcr

TEST_CTL_KCA_SRCS = tests/test_ctl_kca.c src/ctl/ctl_kca.c src/ctl/ctl_wire.c
test_ctl_kca: $(TEST_CTL_KCA_SRCS) src/ctl/ctl_age.h src/ctl/ctl_kca.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTL_KCA_SRCS) -o test_ctl_kca $(LDFLAGS)

ctl_kca_test: test_ctl_kca
	./test_ctl_kca

# what a server knows of a feed that it takes, and whether a zone may go (0.8 B3)
TEST_REPL_MANIFEST_SRCS = tests/test_repl_manifest.c src/lib/dns_krm.c
test_repl_manifest: $(TEST_REPL_MANIFEST_SRCS) src/server/xfr/dns_repl_manifest.c src/server/xfr/dns_repl_manifest.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_REPL_MANIFEST_SRCS) -o test_repl_manifest $(LDFLAGS) -lcrypto

repl_manifest_test: test_repl_manifest
	./test_repl_manifest

# 0.8 B1: both ends of that connection, FreeBSD only
TEST_CTRL_KCW_SRCS = tests/test_ctrl_kcw.c src/ctl/ctl_kcw.c src/tls/tls_msg.c $(CTL_SRCS)
test_ctrl_kcw: $(TEST_CTRL_KCW_SRCS) src/ctrld/ctrl_kcw.c src/ctrld/ctrl_kcw.h src/server/core/dns_ctrl_wire.c src/server/core/dns_ctrl_wire.h src/server/core/dns_ctrl_link.h src/ctl/ctl_kcw.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_KCW_SRCS) -o test_ctrl_kcw $(LDFLAGS) -lcrypto

ctrl_kcw_test: test_ctrl_kcw
	./test_ctrl_kcw

# 0.8 B1: the arguments and the answers of its operations
TEST_CTRL_ENC_SRCS = tests/test_ctrl_enc.c src/server/core/dns_ctrl_enc.c $(RESP_CONF_SRCS) src/ctl/ctl_wire.c $(CTL_KCW_SRCS)
test_ctrl_enc: $(TEST_CTRL_ENC_SRCS) src/server/core/dns_ctrl_enc.h src/server/core/dns_ctrl_wire.h src/ctl/ctl_kcw.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_ENC_SRCS) -o test_ctrl_enc $(LDFLAGS) -lcrypto

ctrl_enc_test: test_ctrl_enc
	./test_ctrl_enc

# 0.8 B1: the state files of karidns-ctrl
TEST_CTRL_STATE_SRCS = tests/test_ctrl_state.c $(CTL_NOKEYS_SRCS)
test_ctrl_state: $(TEST_CTRL_STATE_SRCS) src/ctrld/ctrl_state.c src/ctrld/ctrl_state.h tests/ctl_test.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_STATE_SRCS) -o test_ctrl_state $(LDFLAGS) -lcrypto

ctrl_state_test: test_ctrl_state
	./test_ctrl_state

# 0.8 B1: the JSON of karidns-ctrl
TEST_CTRL_JSON_SRCS = tests/test_ctrl_json.c src/ctrld/ctrl_json.c src/lib/dns_json.c
test_ctrl_json: $(TEST_CTRL_JSON_SRCS) src/ctrld/ctrl_json.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_JSON_SRCS) -o test_ctrl_json $(LDFLAGS)

ctrl_json_test: test_ctrl_json
	./test_ctrl_json

# 0.8 B1: the egress helper of the control channel, FreeBSD only
TEST_CTRL_TX_SRCS = tests/test_ctrl_tx.c $(CTL_TXREC_SRCS)
test_ctrl_tx: $(TEST_CTRL_TX_SRCS) src/ctrld/ctrl_tx.c tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CTRL_TX_SRCS) -o test_ctrl_tx $(LDFLAGS)

ctrl_tx_test: test_ctrl_tx
	./test_ctrl_tx

# 0.8 B1: the client commands of karidns-ctrl
TEST_CTRL_CLIENT_SRCS = tests/test_ctrl_client.c $(CTRL_SERVE_SRCS) src/ctrld/ctrl_state.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_NOKEYS_SRCS)
test_ctrl_client: $(TEST_CTRL_CLIENT_SRCS) src/ctrld/ctrl_client.c src/ctrld/ctrl_call.c src/ctrld/ctrl_main.c tests/ctrl_responder.h tests/ctl_test.h tests/no_fsync.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_CLIENT_SRCS) -o test_ctrl_client $(LDFLAGS) -lcrypto $(CTRL_SERVE_LIBS)

ctrl_client_test: test_ctrl_client
	./test_ctrl_client

# 0.8 B1: the bulk transfers of karidns-ctrl serve
TEST_CTRL_BULK_SRCS = tests/test_ctrl_bulk.c src/ctrld/ctrl_bulk_reg.c $(CTL_NOKEYS_SRCS)
test_ctrl_bulk: $(TEST_CTRL_BULK_SRCS) src/ctrld/ctrl_bulk_reg.h tests/ctl_world.h tests/ctl_test.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_BULK_SRCS) -o test_ctrl_bulk $(LDFLAGS) -lcrypto

ctrl_bulk_test: test_ctrl_bulk
	./test_ctrl_bulk

# 0.8 B1: karidns-ctrl serve, FreeBSD only
# the feeds of `karidns-ctrl serve`: the test includes ctrl_repl.c and ctrl_feed.c
TEST_CTRL_REPL_SRCS = tests/test_ctrl_repl.c src/ctrld/ctrl_state.c src/lib/dns_krm.c src/ctl/ctl_kcr.c src/ctrld/ctrl_bulk_reg.c $(CTL_SRCS)
test_ctrl_repl: $(TEST_CTRL_REPL_SRCS) src/ctrld/ctrl_repl.c src/ctrld/ctrl_repl.h src/ctrld/ctrl_feed.c src/ctrld/ctrl_ages.c src/ctrld/ctrl_feed.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_REPL_SRCS) -o test_ctrl_repl $(LDFLAGS) -lcrypto -lz

ctrl_repl_test: test_ctrl_repl
	./test_ctrl_repl

# the zones that this server takes from the feeds of others: the test includes ctrl_sub.c, and tests/ctrl_up_clock.c ctrl_up.c, tests/ctrl_repl_clock.c ctrl_repl.c: they have the clock of the test
TEST_CTRL_SUB_SRCS = tests/test_ctrl_sub.c tests/ctrl_up_clock.c tests/ctrl_repl_clock.c src/ctrld/ctrl_obj.c src/ctrld/ctrl_client.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctrld/ctrl_state.c src/ctrld/ctrl_feed.c src/ctrld/ctrl_ages.c src/lib/dns_krm.c src/ctl/ctl_kcr.c src/ctl/ctl_kca.c src/ctl/ctl_txrec.c src/ctrld/ctrl_bulk_reg.c $(CTL_NOKEYS_SRCS)
test_ctrl_sub: $(TEST_CTRL_SUB_SRCS) src/ctrld/ctrl_sub.c src/ctrld/ctrl_sub.h src/ctrld/ctrl_up.c src/ctrld/ctrl_up.h src/ctrld/ctrl_obj.h tests/ctrl_sub_world.h tests/ctl_test.h tests/no_fsync.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_SUB_SRCS) -o test_ctrl_sub $(LDFLAGS) -lcrypto -lz

ctrl_sub_test: test_ctrl_sub
	./test_ctrl_sub

TEST_CTRL_SERVE_SRCS = tests/test_ctrl_serve.c src/ctrld/ctrl_kcw.c src/ctrld/ctrl_bulk_reg.c src/ctl/ctl_kcw.c src/ctrld/ctrl_repl.c src/ctrld/ctrl_feed.c src/ctrld/ctrl_ages.c src/ctrld/ctrl_sub.c src/ctrld/ctrl_up.c src/ctrld/ctrl_obj.c src/lib/dns_krm.c src/ctl/ctl_kcr.c src/ctl/ctl_kca.c src/ctrld/ctrl_client.c src/ctrld/ctrl_json.c src/lib/dns_json.c src/ctl/ctl_txrec.c $(CTL_NOKEYS_SRCS)
test_ctrl_serve: $(TEST_CTRL_SERVE_SRCS) src/ctrld/ctrl_serve.c src/ctrld/ctrl_admin.c src/ctrld/ctrl_state.c src/ctrld/ctrl_serve.h tests/ctl_test.h tests/no_fsync.h tests/ctl_fake_pq.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_CTRL_SERVE_SRCS) -o test_ctrl_serve $(LDFLAGS) -lcrypto -lz

ctrl_serve_test: test_ctrl_serve
	./test_ctrl_serve

# 0.8 B1: the manager's side of the remote control channel
TEST_CTRL_SUP_SRCS = tests/test_ctrl_sup.c src/server/core/dns_child_sup.c src/server/core/dns_child_log.c src/server/core/dns_priv_sandbox.c $(CTL_TXREC_SRCS) $(CONF_SRCS)
test_ctrl_sup: $(TEST_CTRL_SUP_SRCS) src/server/core/dns_ctrl_sup.c src/server/core/dns_ctrl_sup.h src/server/core/dns_ctrl_link.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CTRL_SUP_SRCS) -o test_ctrl_sup $(LDFLAGS) -lcrypto -lpthread -lm

ctrl_sup_test: test_ctrl_sup
	./test_ctrl_sup

# 0.8 B1: karictl remote
TEST_KARICTL_REMOTE_SRCS = tests/test_karictl_remote.c
test_karictl_remote: $(TEST_KARICTL_REMOTE_SRCS) tools/admin/karictl_remote.c tools/admin/karictl_remote.h src/lib/dns_ctrl_admin.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_KARICTL_REMOTE_SRCS) -o test_karictl_remote $(LDFLAGS)

karictl_remote_test: test_karictl_remote
	./test_karictl_remote

TEST_ZONE_CANON_SRCS = tests/test_zone_canon.c src/zone/dns_zone_canon.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
test_zone_canon: $(TEST_ZONE_CANON_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ZONE_CANON_SRCS) -o test_zone_canon $(LDFLAGS) -lcrypto

zone_canon_test: test_zone_canon
	./test_zone_canon

TEST_ZONE_KRS_SRCS = tests/test_zone_krs.c $(KRS_SRCS) src/zone/dns_zone_krs_diff.c src/zone/dns_zone_krs_build.c src/lib/dns_krm.c src/zone/dns_zone_canon.c src/zone/dns_zone_image.c $(CONF_SRCS) $(TEST_SYSLOG_QUIET)
test_zone_krs: $(TEST_ZONE_KRS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_ZONE_KRS_SRCS) -o test_zone_krs $(LDFLAGS) -lcrypto

zone_krs_test: test_zone_krs
	./test_zone_krs

TEST_ZONE_SIGN_SRCS = tests/test_zone_sign.c $(SIGNZONE_LIB_SRCS)
test_zone_sign: $(TEST_ZONE_SIGN_SRCS) tests/dnssec_kat.h
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_ZONE_SIGN_SRCS) -o test_zone_sign $(LDFLAGS) -lcrypto

zone_sign_test: test_zone_sign
	./test_zone_sign

# the engine signs in threads (docs/karidns-signzone.md --threads): the unit test under ThreadSanitizer
test_zone_sign-tsan: $(TEST_ZONE_SIGN_SRCS) tests/dnssec_kat.h
	$(CC_DEPS) $(TSAN_CFLAGS) -I. $(TEST_ZONE_SIGN_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread

test_repl_pub: $(TEST_REPL_PUB_SRCS) src/server/xfr/dns_repl_pub.c src/server/xfr/dns_repl_pub.h tests/ctl_test.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_REPL_PUB_SRCS) -o test_repl_pub $(LDFLAGS) -lcrypto -lpthread -lm

test_repl_pub-tsan: $(TEST_REPL_PUB_SRCS) src/server/xfr/dns_repl_pub.c src/server/xfr/dns_repl_pub.h tests/ctl_test.h
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_REPL_PUB_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

repl_pub_test: test_repl_pub
	./test_repl_pub

test_repl_sub: $(TEST_REPL_SUB_SRCS) src/server/xfr/dns_repl_sub.c src/server/xfr/dns_repl_sub.h tests/ctl_test.h tests/no_fsync.h
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_REPL_SUB_SRCS) -o test_repl_sub $(LDFLAGS) -lcrypto -lpthread -lm

test_repl_sub-tsan: $(TEST_REPL_SUB_SRCS) src/server/xfr/dns_repl_sub.c src/server/xfr/dns_repl_sub.h tests/ctl_test.h
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_REPL_SUB_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread -lm

repl_sub_test: test_repl_sub
	./test_repl_sub

test_snapshot_rebuild: $(TEST_SNAPREBUILD_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_SNAPREBUILD_SRCS) -o test_snapshot_rebuild $(LDFLAGS) -lcrypto -lpthread -lm

snapshot_rebuild_test: test_snapshot_rebuild
	./test_snapshot_rebuild

test_dnssec_proofs: $(TEST_DNSSECPROOFS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSSECPROOFS_SRCS) -o test_dnssec_proofs $(LDFLAGS) -lcrypto -lpthread -lm

dnssec_proofs_test: test_dnssec_proofs
	./test_dnssec_proofs

test_deleg: $(TEST_DELEG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DELEG_SRCS) -o test_deleg $(LDFLAGS) -lcrypto -lpthread -lm

deleg_test: test_deleg
	./test_deleg

test_query_engine_protocol: $(TEST_QEPROTO_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_QEPROTO_SRCS) -o test_query_engine_protocol $(LDFLAGS) -lcrypto -lpthread -lm

qe_protocol_test: test_query_engine_protocol
	./test_query_engine_protocol

test_hash_table: $(TEST_HASH_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_HASH_SRCS) -o test_hash_table $(LDFLAGS) -lcrypto -lpthread -lm

hash_test: test_hash_table
	./test_hash_table

test_epoch_rcu: $(TEST_EPOCH_RCU_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_EPOCH_RCU_SRCS) -o test_epoch_rcu $(LDFLAGS) -lpthread

epoch_rcu_test: test_epoch_rcu
	./test_epoch_rcu

# R-25: the RCU unit test is also run under ThreadSanitizer (tests/run_rcu_tsan_test.sh)
test_epoch_rcu-tsan: $(TEST_EPOCH_RCU_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_EPOCH_RCU_SRCS) -o $@ $(TSAN_LDFLAGS) -lpthread

# The unit tests that tests/run_rcu_tsan_units_test.sh runs under ThreadSanitizer, for one parallel make
# (the test builds them with -j: one cc per binary, about 100 s one after the other on the build host)
TSAN_TEST_BINS = karidns-tls-tsan test_child_sup-tsan test_tls-tsan test_tls_bell-tsan test_tls_peer-tsan test_tls_client-tsan test_tls_proxy-tsan test_tls_msg-tsan test_epoch_rcu-tsan test_said_once-tsan test_zone_sign-tsan karidns-signzone-tsan test_zone_dir-tsan test_park-tsan test_db_fetch-tsan test_park_worker-tsan test_db_stream-tsan test_pdns_reader-tsan test_db_registry-tsan test_server_core-tsan test_db_store-tsan test_xfr_store-tsan test_store-tsan test_response_cache-tsan test_repl_pub-tsan test_update_queue-tsan test_repl_sub-tsan
tsan-test-bins: $(TSAN_TEST_BINS)
.PHONY: tsan-test-bins

TEST_TAPSTAT_SRCS = tests/test_tapstat.c tools/tapstat/tapstat_core.c tools/common/dnstap_decode.c $(DNS_LIB_SRCS) $(TEST_SYSLOG_QUIET)
test_tapstat: $(TEST_TAPSTAT_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_TAPSTAT_SRCS) -o test_tapstat $(LDFLAGS) -lcrypto

tapstat_test: test_tapstat
	./test_tapstat

test_dnstap_engine: $(TEST_DNSTAP_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSTAP_SRCS) -o test_dnstap_engine $(LDFLAGS) -lcrypto -lpthread -lm

dnstap_test: test_dnstap_engine
	./test_dnstap_engine

test_edns_ecs_engine: $(TEST_EDNS_ECS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_EDNS_ECS_SRCS) -o test_edns_ecs_engine $(LDFLAGS) -lcrypto -lpthread -lm

edns_ecs_test: test_edns_ecs_engine
	./test_edns_ecs_engine

test_rfc_vectors: $(TEST_RFC_VECTORS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_RFC_VECTORS_SRCS) -o test_rfc_vectors $(LDFLAGS) -lcrypto -lpthread -lm

rfc_vectors_test: test_rfc_vectors
	./test_rfc_vectors

test_dynamic_update_engine: $(TEST_DYN_UPDATE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DYN_UPDATE_SRCS) -o test_dynamic_update_engine $(LDFLAGS) -lcrypto -lpthread -lm

dynamic_update_test: test_dynamic_update_engine
	./test_dynamic_update_engine

test_axfr_ixfr_engine: $(TEST_AXFR_IXFR_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_AXFR_IXFR_SRCS) -o test_axfr_ixfr_engine $(LDFLAGS) -lcrypto -lpthread -lm

axfr_ixfr_test: test_axfr_ixfr_engine
	./test_axfr_ixfr_engine

test_rrl_engine: $(TEST_RRL_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_RRL_SRCS) -o test_rrl_engine $(LDFLAGS) -lcrypto -lpthread -lm

rrl_test: test_rrl_engine
	./test_rrl_engine

test_query_engine_expanded: $(TEST_QUERY_EXP_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_QUERY_EXP_SRCS) -o test_query_engine_expanded $(LDFLAGS) -lcrypto -lpthread -lm

query_expanded_test: test_query_engine_expanded
	./test_query_engine_expanded

test_response_cache: $(RESPONSE_CACHE_TEST_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(RESPONSE_CACHE_TEST_SRCS) -o test_response_cache $(LDFLAGS) -lcrypto -lpthread -lm

response_cache_test: test_response_cache
	./test_response_cache

test_vulnerability_fixes: $(VULN_TEST_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(VULN_TEST_SRCS) -o test_vulnerability_fixes $(LDFLAGS) -lcrypto -lpthread -lm

vulnerability_test: test_vulnerability_fixes
	./test_vulnerability_fixes

test_catalog_zone_engine: $(TEST_CATALOG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_CATALOG_SRCS) -o test_catalog_zone_engine $(LDFLAGS) -lcrypto -lpthread -lm

catalog_zone_test: test_catalog_zone_engine
	./test_catalog_zone_engine

test_snapshot_sandbox_engine: $(TEST_SANDBOX_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_SANDBOX_SRCS) -o test_snapshot_sandbox_engine $(LDFLAGS) -lcrypto -lpthread -lm

snapshot_sandbox_test: test_snapshot_sandbox_engine
	./test_snapshot_sandbox_engine

test_dag_tools: $(TEST_DAG_TOOLS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DAG_TOOLS_SRCS) -o test_dag_tools $(LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

dag_tools_test: test_dag_tools
	./test_dag_tools

test_dag_format: $(TEST_DAGFORMAT_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DAGFORMAT_SRCS) -o test_dag_format $(LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

dag_format_test: test_dag_format
	./test_dag_format

test_dag_iter: $(TEST_DAG_ITER_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DAG_ITER_SRCS) -o test_dag_iter $(LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

dag_iter_test: test_dag_iter
	./test_dag_iter

test_dnsqps: $(TEST_DNSQPS_SRCS)
	$(CC_DEPS) $(CFLAGS) $(DQ_XDP_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSQPS_SRCS) -o test_dnsqps $(LDFLAGS) -lssl -lcrypto -lz $(DQ_XDP_LIBS)

dnsqps_test: test_dnsqps
	./test_dnsqps

# the DNS over TLS server of tests/run_dnsqps_tls_test.sh (not a unit test, not installed)
dns_tls_mock: tests/dns_tls_mock.c
	$(CC_DEPS) $(CFLAGS) tests/dns_tls_mock.c -o dns_tls_mock $(LDFLAGS) -lssl -lcrypto -lpthread

test_dq_plat: $(TEST_DQ_PLAT_SRCS)
	$(CC_DEPS) $(CFLAGS) $(TEST_DQ_PLAT_SRCS) -o test_dq_plat $(LDFLAGS) $(WIN_LDFLAGS)

dq_plat_test: test_dq_plat
	./test_dq_plat

test_dnsswarm: $(TEST_DNSSWARM_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSSWARM_SRCS) -o test_dnsswarm $(LDFLAGS) -lssl -lcrypto -lz

dnsswarm_test: test_dnsswarm
	./test_dnsswarm

test_coverage_sweep: $(TEST_COV_SWEEP_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_COV_SWEEP_SRCS) -o test_coverage_sweep $(LDFLAGS) -lcrypto -lpthread -lm

coverage_sweep_test: test_coverage_sweep
	./test_coverage_sweep

test_coverage_sweep_dag: $(TEST_COV_SWEEP_DAG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_COV_SWEEP_DAG_SRCS) -o test_coverage_sweep_dag $(LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

coverage_sweep_dag_test: test_coverage_sweep_dag
	./test_coverage_sweep_dag

test_coverage_sweep_net: $(TEST_COV_SWEEP_NET_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_COV_SWEEP_NET_SRCS) -o test_coverage_sweep_net $(LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

coverage_sweep_net_test: test_coverage_sweep_net
	./test_coverage_sweep_net

test_coverage_sweep_tools: $(TEST_COV_SWEEP_TOOLS_SRCS) tools/admin/karicheck.c tools/admin/karictl.c
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_COV_SWEEP_TOOLS_SRCS) -o test_coverage_sweep_tools $(LDFLAGS) -lssl -lcrypto -lpthread -lm

# the same with the code log, for tests/run_karicheck_codes_test.sh
test_coverage_sweep_tools-codelog: $(TEST_COV_SWEEP_TOOLS_SRCS) tools/admin/karicheck.c tools/admin/karictl.c
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -DKARIDNS_DIAG_CODELOG -I. $(TEST_COV_SWEEP_TOOLS_SRCS) -o test_coverage_sweep_tools-codelog $(LDFLAGS) -lssl -lcrypto -lpthread -lm

coverage_sweep_tools_test: test_coverage_sweep_tools
	./test_coverage_sweep_tools

test_dag_reassembly: $(TEST_DAGREASM_SRCS)
	$(CC_DEPS) $(CFLAGS) -I. $(TEST_DAGREASM_SRCS) -o test_dag_reassembly $(LDFLAGS)

dag_reassembly_test: test_dag_reassembly
	./test_dag_reassembly

test_server_core: $(TEST_SERVER_CORE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_SERVER_CORE_SRCS) -o test_server_core $(LDFLAGS) -lcrypto -lpthread -lm

server_core_test: test_server_core
	./test_server_core

test_fi_parsers: $(TEST_FI_PARSERS_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_PARSERS_SRCS) -o test_fi_parsers $(LDFLAGS) $(FI_WRAP_LDFLAGS) -lcrypto

fi_parsers_test: test_fi_parsers
	./test_fi_parsers

test_fi_wire: $(TEST_FI_WIRE_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_WIRE_SRCS) -o test_fi_wire $(LDFLAGS) $(FI_WRAP_LDFLAGS) -lcrypto

fi_wire_test: test_fi_wire
	./test_fi_wire

test_fi_snapshot: $(TEST_FI_SNAPSHOT_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_SNAPSHOT_SRCS) -o test_fi_snapshot $(LDFLAGS) $(FI_WRAP_LDFLAGS) -lcrypto -lpthread -lm

fi_snapshot_test: test_fi_snapshot
	./test_fi_snapshot

test_fi_xfr: $(TEST_FI_XFR_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_XFR_SRCS) -o test_fi_xfr $(LDFLAGS) $(FI_WRAP_LDFLAGS) -lcrypto -lpthread -lm

fi_xfr_test: test_fi_xfr
	./test_fi_xfr

test_fi_misc: $(TEST_FI_MISC_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_MISC_SRCS) -o test_fi_misc $(LDFLAGS) $(FI_WRAP_LDFLAGS) -lcrypto -lpthread -lm

fi_misc_test: test_fi_misc
	./test_fi_misc

test_fi_dag: $(TEST_FI_DAG_SRCS)
	$(CC_DEPS) $(CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_FI_DAG_SRCS) -o test_fi_dag $(LDFLAGS) $(FI_WRAP_LDFLAGS) $(FI_WRAP_SSL_LDFLAGS) -lssl -lcrypto -lpthread -lm -lz $(IDN_LDFLAGS)

fi_dag_test: test_fi_dag
	./test_fi_dag

# Binaries behind unit-tests, so they can be built in parallel first
# (`make -j$(nproc) unit-test-bins`); the tests themselves then run one by one.
UT_BINS = test_child_sup test_tls test_tls_link test_tls_bell test_tls_peer test_tls_client test_tls_proxy test_tls_msg test_dns_diag test_mem_advice test_said_once test_cidr test_tinydns_parser test_asan_overflow test_conf_include test_config_directives test_acl_match test_listen_on test_xfr_opts test_server_stmt test_wire_helpers test_zone_image test_zone_parser_paths test_tinydns_paths test_sig0_sign test_dnssec_key test_zone_canon test_zone_krs test_zone_sign test_snapshot_rebuild test_repl_pub test_repl_sub test_dnssec_proofs test_deleg test_query_engine_protocol test_dag_format test_dag_iter test_dnsqps test_dag_reassembly test_hash_table test_epoch_rcu test_dnstap_engine test_tapstat test_edns_ecs_engine test_rfc_vectors test_dynamic_update_engine test_axfr_ixfr_engine test_rrl_engine test_query_engine_expanded test_response_cache test_vulnerability_fixes test_catalog_zone_engine test_snapshot_sandbox_engine test_dag_tools test_server_core test_fi_parsers test_fi_wire test_fi_snapshot test_fi_xfr test_fi_misc test_fi_dag test_db_stream test_pdns_reader test_presigned test_zone_text test_zone_import test_db_supervisor test_plugin_msg test_db_sqlite3 test_db_registry test_zone_dir test_park test_db_fetch test_park_worker test_db_pgsql test_db_store test_store test_xfr_store test_store_status test_ctl_wire test_ctl_crypto test_ctl_proto test_ctl_transport test_karictl_remote test_ctrl_sup test_ctrl_serve test_ctrl_repl test_ctrl_sub test_ctrl_kcw test_ctrl_enc test_ctrl_client test_ctrl_tx test_ctrl_json test_ctrl_state test_ctl_txrec test_ctl_kcw test_ctl_kcr test_ctl_kca test_repl_manifest test_ctrl_feed test_ctrl_ages test_ctrl_bulk test_karictl_report test_error_codes test_dq_plat test_dnsswarm test_crash_record test_update_queue

unit-test-bins: $(UT_BINS)

# The coverage sweeps (engine / dag options / dag network / tools) are long,
# coverage-oriented drivers: `make coverage` runs them through run_all_suite.sh,
# `make sweep-tests` runs them on their own. They are not part of unit-tests.
sweep-tests: coverage_sweep_test coverage_sweep_dag_test coverage_sweep_net_test coverage_sweep_tools_test

.PHONY: check-layers check-lists
# 0.8 R3: the layer rule of the includes (src/lib < config < zone < db < zoneio < server; src/ctl beside them) and the paths of src/SIBLINGS; what the
# control channel code may not call (docs/kdctl1-spec.md 6.7); the calls that make a descriptor in the program that the Backend is part of (it makes no I/O of its own); where clear text may go to a primary or a NOTIFY target; the number of what karidns and karidns-tls exchange; under a second, perl only
check-layers: check-lists
	perl tests/check_layer_includes.pl
	perl tests/check_siblings.pl --check-paths
	perl tests/check_ctl_crypto_lint.pl
	perl tests/check_backend_io.pl
	perl tests/check_peer_open.pl
	perl tests/check_replica_delete.pl
	perl tests/check_tls_layout.pl

# 0.8: the hand-written lists of this file agree (a unit test is in every list it belongs to, no name twice, no missing source)
check-lists:
	perl tests/check_makefile_lists.pl

unit-tests: check-layers child_sup_test dns_diag_test mem_advice_test said_once_test cidr_test tinydns_test asan_test include_test config_directives_test acl_match_test listen_on_test xfr_opts_test server_stmt_test wire_helpers_test zone_image_test zone_parser_paths_test tinydns_paths_test sig0_sign_test dnssec_key_test zone_canon_test zone_krs_test zone_sign_test snapshot_rebuild_test repl_pub_test repl_sub_test dnssec_proofs_test deleg_test qe_protocol_test dag_format_test dag_iter_test dag_reassembly_test hash_test epoch_rcu_test dnstap_test tapstat_test edns_ecs_test rfc_vectors_test dynamic_update_test axfr_ixfr_test rrl_test query_expanded_test response_cache_test vulnerability_test catalog_zone_test snapshot_sandbox_test dag_tools_test server_core_test fi_parsers_test fi_wire_test fi_snapshot_test fi_xfr_test fi_misc_test fi_dag_test db_stream_test pdns_reader_test presigned_test zone_text_test zone_import_test db_supervisor_test plugin_msg_test db_sqlite3_test db_registry_test zone_dir_test park_test db_fetch_test park_worker_test db_pgsql_test store_test store_status_test db_store_test xfr_store_test dnsqps_test ctl_wire_test ctl_crypto_test ctl_proto_test ctl_transport_test karictl_remote_test ctrl_sup_test ctrl_serve_test ctrl_repl_test ctrl_sub_test ctrl_kcw_test ctrl_enc_test ctrl_client_test ctrl_tx_test ctrl_json_test ctrl_state_test ctl_txrec_test ctl_kcw_test ctl_kcr_test ctl_kca_test repl_manifest_test ctrl_feed_test ctrl_ages_test ctrl_bulk_test karictl_report_test error_codes_test dq_plat_test dnsswarm_test crash_record_test tls_test tls_link_test tls_bell_test tls_peer_test tls_client_test tls_proxy_test tls_msg_test update_queue_test

# --- Unit tests under ASan + UBSan --------------------------------------------
# The plain test_* targets above are built with the production CFLAGS (-O3 -flto),
# so tests such as test_asan_overflow are NOT actually sanitizer-checked by
# "make asan_test". These targets rebuild the same test binaries with
# -fsanitize=address,undefined (UBSan findings are fatal) and run them.
#   make unit-tests-asan                 # leak detection off (default)
#   make unit-tests-asan UT_ASAN_LEAKS=1 # also enable LeakSanitizer
UT_ASAN_LEAKS ?= 0
# each binary of unit-tests-asan gets at most UT_TIMEOUT seconds; a hung one prints its thread backtraces and fails
# (tests/run_unit_with_watchdog.sh) instead of blocking CI until the job timeout
# (tests/ut_limit.sh: the store tests get UT_TIMEOUT_LONG, as in tests/run_all_suite.sh --asan)
UT_TIMEOUT ?= 300
UT_TIMEOUT_LONG ?= 900
UT_ASAN_CFLAGS = -O1 -g -Wall -Wextra -std=c11 -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -DSANITIZER_BUILD -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -fPIE $(VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(IDN_CFLAGS) $(SRC_INC_FLAGS)
UT_ASAN_LDFLAGS = -fsanitize=address,undefined -pthread -lm $(BREW_LDFLAGS) $(DARWIN_LDFLAGS)

# Every source is compiled once per variant and the objects are shared by all
# the -asan test binaries (.uta.o: with -DKARIDNS_UNIT_TEST=1, .utn.o: without);
# compiling each binary from source rebuilt ~18 files per binary.
.SUFFIXES: .uta.o .utn.o .c
.c.uta.o:
	$(CC) $(UT_ASAN_CFLAGS) $(DBSQ_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(DEPFLAGS) -c $< -o $@
.c.utn.o:
	$(CC) $(UT_ASAN_CFLAGS) -I. $(DEPFLAGS) -c $< -o $@
# test sources that #include a tool's .c file
tests/test_dag_format.uta.o tests/test_dag_iter.uta.o tests/test_coverage_sweep_dag.uta.o tests/test_coverage_sweep_net.uta.o: tools/dag/dag.c
tests/test_coverage_sweep_tools.uta.o: tools/admin/karicheck.c tools/admin/karictl.c
tests/test_coverage_sweep_karictl_main.uta.o: tools/admin/karictl.c
tests/test_db_sqlite3.uta.o: src/db/karidns_dbloader.c src/db/dns_db_driver.h

test_db_stream-asan: $(TEST_DBSTREAM_SRCS:.c=.uta.o)
	$(CC) $(TEST_DBSTREAM_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_db_registry-asan: $(TEST_DB_REGISTRY_SRCS:.c=.uta.o)
	$(CC) $(TEST_DB_REGISTRY_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_zone_dir-asan: $(TEST_ZONE_DIR_SRCS:.c=.uta.o)
	$(CC) $(TEST_ZONE_DIR_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_park-asan: $(TEST_PARK_SRCS:.c=.uta.o)
	$(CC) $(TEST_PARK_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lpthread

test_db_fetch-asan: $(TEST_DB_FETCH_SRCS:.c=.uta.o)
	$(CC) $(TEST_DB_FETCH_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm
test_db_store-asan: $(TEST_DB_STORE_SRCS:.c=.uta.o)
	$(CC) $(TEST_DB_STORE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) $(DB_STORE_WRAP_LDFLAGS) -lcrypto -lpthread -lm

test_xfr_store-asan: $(TEST_XFR_STORE_SRCS:.c=.uta.o)
	$(CC) $(TEST_XFR_STORE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_park_worker-asan: $(TEST_PARK_WORKER_SRCS:.c=.uta.o)
	$(CC) $(TEST_PARK_WORKER_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_pdns_reader-asan: $(TEST_PDNS_READER_SRCS:.c=.uta.o)
	$(CC) $(TEST_PDNS_READER_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_presigned-asan: $(TEST_PRESIGNED_SRCS:.c=.uta.o)
	$(CC) $(TEST_PRESIGNED_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_zone_text-asan: $(TEST_ZONE_TEXT_SRCS:.c=.uta.o)
	$(CC) $(TEST_ZONE_TEXT_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

# the importer test uses the PostgreSQL client library of the driver it is built with (DB_DRIVERS), so its objects carry the driver flags
tests/test_zone_import.uta.o: tests/test_zone_import.c src/zoneio/dns_zone_import.h src/zoneio/dns_zone_export.h src/db/dns_db_driver.h
	$(CC) $(UT_ASAN_CFLAGS) $(DBLOADER_DRV_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(DEPFLAGS) -c tests/test_zone_import.c -o $@
src/db/dns_db_pgsql.uta.o: src/db/dns_db_pgsql.c src/db/dns_db_driver.h
	$(CC) $(UT_ASAN_CFLAGS) -DKARIDNS_DB_POSTGRESQL $(DBPG_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(DEPFLAGS) -c src/db/dns_db_pgsql.c -o $@

test_zone_import-asan: $(TEST_ZONE_IMPORT_BASE:.c=.uta.o) $(DBLOADER_DRV_SRCS:.c=.uta.o)
	$(CC) $(TEST_ZONE_IMPORT_BASE:.c=.uta.o) $(DBLOADER_DRV_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm $(DBLOADER_DRV_LIBS)

test_db_supervisor-asan: $(TEST_DB_SUPERVISOR_SRCS:.c=.uta.o)
	$(CC) $(TEST_DB_SUPERVISOR_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_child_sup-asan: $(TEST_CHILD_SUP_SRCS:.c=.uta.o)
	$(CC) $(TEST_CHILD_SUP_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_plugin_msg-asan: $(TEST_PLUGIN_MSG_SRCS:.c=.uta.o)
	$(CC) $(TEST_PLUGIN_MSG_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)
test_crash_record-asan: $(TEST_CRASH_RECORD_SRCS:.c=.uta.o)
	$(CC) $(TEST_CRASH_RECORD_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

# B10: the PostgreSQL driver test includes the driver source, so one object; without libpq a stub that reports SKIP
tests/test_db_pgsql.uta.o: tests/test_db_pgsql.c src/db/dns_db_pgsql.c src/db/dns_db_driver.h
	$(CC) $(UT_ASAN_CFLAGS) -DKARIDNS_DB_POSTGRESQL $(DBPG_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(DEPFLAGS) -c tests/test_db_pgsql.c -o $@

test_db_pgsql-asan: tests/test_db_pgsql.c src/db/dns_db_pgsql.c src/db/dns_db_driver.h
	@if [ -z "$(DBPG_HAVE)" ]; then printf '#!/bin/sh\necho "SKIP: libpq is not installed (test_db_pgsql-asan)"\n' > $@; chmod +x $@; exit 0; fi; \
	$(MAKE) tests/test_db_pgsql.uta.o && echo "$(CC) tests/test_db_pgsql.uta.o -o $@" && $(CC) tests/test_db_pgsql.uta.o -o $@ $(UT_ASAN_LDFLAGS) $(DBPG_LIBS)

test_db_sqlite3-asan: $(TEST_DB_SQLITE3_SRCS:.c=.uta.o)
	$(CC) $(TEST_DB_SQLITE3_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm $(DBSQ_LIBS)

test_cidr-asan: $(TEST_CIDR_SRCS:.c=.uta.o)
	$(CC) $(TEST_CIDR_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_tinydns_parser-asan: $(TEST_TINYDNS_SRCS:.c=.utn.o)
	$(CC) $(TEST_TINYDNS_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_asan_overflow-asan: $(TEST_ASAN_SRCS:.c=.utn.o)
	$(CC) $(TEST_ASAN_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_conf_include-asan: $(TEST_CONF_SRCS:.c=.utn.o)
	$(CC) $(TEST_CONF_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_dns_diag-asan: $(TEST_DNSDIAG_SRCS:.c=.utn.o)
	$(CC) $(TEST_DNSDIAG_SRCS:.c=.utn.o) -o $@  $(UT_ASAN_LDFLAGS)

test_mem_advice-asan: $(TEST_MEMADV_SRCS:.c=.uta.o)
	$(CC) $(TEST_MEMADV_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_karictl_report-asan: $(TEST_KARICTL_REPORT_SRCS:.c=.uta.o)
	$(CC) $(TEST_KARICTL_REPORT_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)
test_error_codes-asan: $(TEST_ERROR_CODES_SRCS:.c=.uta.o)
	$(CC) $(TEST_ERROR_CODES_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_said_once-asan: $(TEST_SAID_ONCE_SRCS:.c=.utn.o)
	$(CC) $(TEST_SAID_ONCE_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lpthread

test_config_directives-asan: $(TEST_CONFDIR_SRCS:.c=.utn.o)
	$(CC) $(TEST_CONFDIR_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_acl_match-asan: $(TEST_ACLM_SRCS:.c=.utn.o)
	$(CC) $(TEST_ACLM_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_listen_on-asan: $(TEST_LISTEN_SRCS:.c=.utn.o)
	$(CC) $(TEST_LISTEN_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_xfr_opts-asan: $(TEST_XFROPTS_SRCS:.c=.utn.o)
	$(CC) $(TEST_XFROPTS_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_server_stmt-asan: $(TEST_SRVSTMT_SRCS:.c=.utn.o)
	$(CC) $(TEST_SRVSTMT_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_wire_helpers-asan: $(TEST_WIREHELP_SRCS:.c=.utn.o)
	$(CC) $(TEST_WIREHELP_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_zone_image-asan: $(TEST_ZONEIMAGE_SRCS:.c=.utn.o)
	$(CC) $(TEST_ZONEIMAGE_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -Wl,--wrap=compare_canonical_name -lcrypto

test_zone_parser_paths-asan: $(TEST_ZONEPATHS_SRCS:.c=.utn.o)
	$(CC) $(TEST_ZONEPATHS_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_tinydns_paths-asan: $(TEST_TINYPATHS_SRCS:.c=.utn.o)
	$(CC) $(TEST_TINYPATHS_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_sig0_sign-asan: $(TEST_SIG0_SRCS:.c=.utn.o)
	$(CC) $(TEST_SIG0_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_dnssec_key-asan: $(TEST_DNSSEC_KEY_SRCS:.c=.utn.o)
	$(CC) $(TEST_DNSSEC_KEY_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_tls-asan: $(TEST_TLS_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto

test_tls_link-asan: $(TEST_TLS_LINK_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_LINK_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_tls_bell-asan: $(TEST_TLS_BELL_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_BELL_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_tls_peer-asan: $(TEST_TLS_PEER_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_PEER_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_tls_client-asan: $(TEST_TLS_CLIENT_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_CLIENT_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto

test_tls_proxy-asan: $(TEST_TLS_PROXY_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_PROXY_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto

test_update_queue-asan: $(TEST_UPDATE_QUEUE_SRCS:.c=.uta.o)
	$(CC) $(TEST_UPDATE_QUEUE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread

test_tls_msg-asan: $(TEST_TLS_MSG_SRCS:.c=.uta.o)
	$(CC) $(TEST_TLS_MSG_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lm

test_ctl_kcw-asan: $(TEST_CTL_KCW_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_KCW_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)
test_ctrl_feed-asan: $(TEST_CTRL_FEED_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_FEED_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctrl_ages-asan: $(TEST_CTRL_AGES_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_AGES_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctl_kcr-asan: $(TEST_CTL_KCR_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_KCR_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)

test_ctl_kca-asan: $(TEST_CTL_KCA_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_KCA_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)
test_repl_manifest-asan: $(TEST_REPL_MANIFEST_SRCS:.c=.uta.o)
	$(CC) $(TEST_REPL_MANIFEST_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctrl_bulk-asan: $(TEST_CTRL_BULK_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_BULK_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctrl_kcw-asan: $(TEST_CTRL_KCW_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_KCW_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctrl_enc-asan: $(TEST_CTRL_ENC_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_ENC_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctl_txrec-asan: $(TEST_CTL_TXREC_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_TXREC_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)

test_ctrl_state-asan: $(TEST_CTRL_STATE_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_STATE_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctrl_json-asan: $(TEST_CTRL_JSON_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_JSON_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)

test_ctrl_tx-asan: $(TEST_CTRL_TX_SRCS:.c=.uta.o)
	$(CC) $(TEST_CTRL_TX_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_ctrl_client-asan: $(TEST_CTRL_CLIENT_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_CLIENT_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto $(CTRL_SERVE_LIBS)

test_ctrl_repl-asan: $(TEST_CTRL_REPL_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_REPL_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lz

test_ctrl_sub-asan: $(TEST_CTRL_SUB_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_SUB_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lz

test_ctrl_serve-asan: $(TEST_CTRL_SERVE_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTRL_SERVE_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lz

test_ctrl_sup-asan: $(TEST_CTRL_SUP_SRCS:.c=.uta.o)
	$(CC) $(TEST_CTRL_SUP_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto -lpthread -lm

test_karictl_remote-asan: $(TEST_KARICTL_REMOTE_SRCS:.c=.uta.o)
	$(CC) $(TEST_KARICTL_REMOTE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS)

test_ctl_wire-asan: $(TEST_CTL_WIRE_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_WIRE_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctl_crypto-asan: $(TEST_CTL_CRYPTO_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_CRYPTO_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctl_proto-asan: $(TEST_CTL_PROTO_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_PROTO_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_ctl_transport-asan: $(TEST_CTL_TRANSPORT_SRCS:.c=.utn.o)
	$(CC) $(TEST_CTL_TRANSPORT_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_zone_canon-asan: $(TEST_ZONE_CANON_SRCS:.c=.utn.o)
	$(CC) $(TEST_ZONE_CANON_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_zone_krs-asan: $(TEST_ZONE_KRS_SRCS:.c=.uta.o)
	$(CC) $(TEST_ZONE_KRS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_zone_sign-asan: $(TEST_ZONE_SIGN_SRCS:.c=.utn.o)
	$(CC) $(TEST_ZONE_SIGN_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_repl_pub-asan: $(TEST_REPL_PUB_SRCS:.c=.uta.o)
	$(CC) $(TEST_REPL_PUB_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_repl_sub-asan: $(TEST_REPL_SUB_SRCS:.c=.uta.o)
	$(CC) $(TEST_REPL_SUB_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_snapshot_rebuild-asan: $(TEST_SNAPREBUILD_SRCS:.c=.uta.o)
	$(CC) $(TEST_SNAPREBUILD_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_dnssec_proofs-asan: $(TEST_DNSSECPROOFS_SRCS:.c=.uta.o)
	$(CC) $(TEST_DNSSECPROOFS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_deleg-asan: $(TEST_DELEG_SRCS:.c=.uta.o)
	$(CC) $(TEST_DELEG_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_query_engine_protocol-asan: $(TEST_QEPROTO_SRCS:.c=.uta.o)
	$(CC) $(TEST_QEPROTO_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_hash_table-asan: $(TEST_HASH_SRCS:.c=.uta.o)
	$(CC) $(TEST_HASH_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_epoch_rcu-asan: $(TEST_EPOCH_RCU_SRCS:.c=.uta.o)
	$(CC) $(TEST_EPOCH_RCU_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lpthread

test_tapstat-asan: $(TEST_TAPSTAT_SRCS:.c=.uta.o)
	$(CC) $(TEST_TAPSTAT_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

# A frame limit: a worker_ctx_t is 2 MB, and clang puts the test functions into main() and under ASan gives each its own place: four of them were more than the 8 MB
# stack of Linux.  The limit fails the build with every compiler, whatever the stack of the host (-Werror as such: gcc and clang share no spelling for this one warning)
tests/test_dnstap_engine.uta.o: tests/test_dnstap_engine.c
	$(CC) $(UT_ASAN_CFLAGS) $(DBSQ_CFLAGS) -Wframe-larger-than=1048576 -Werror -DKARIDNS_UNIT_TEST=1 -I. $(DEPFLAGS) -c tests/test_dnstap_engine.c -o $@

test_dnstap_engine-asan: $(TEST_DNSTAP_SRCS:.c=.uta.o)
	$(CC) $(TEST_DNSTAP_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_edns_ecs_engine-asan: $(TEST_EDNS_ECS_SRCS:.c=.uta.o)
	$(CC) $(TEST_EDNS_ECS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_rfc_vectors-asan: $(TEST_RFC_VECTORS_SRCS:.c=.uta.o)
	$(CC) $(TEST_RFC_VECTORS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_dynamic_update_engine-asan: $(TEST_DYN_UPDATE_SRCS:.c=.uta.o)
	$(CC) $(TEST_DYN_UPDATE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_axfr_ixfr_engine-asan: $(TEST_AXFR_IXFR_SRCS:.c=.uta.o)
	$(CC) $(TEST_AXFR_IXFR_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_rrl_engine-asan: $(TEST_RRL_SRCS:.c=.uta.o)
	$(CC) $(TEST_RRL_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_query_engine_expanded-asan: $(TEST_QUERY_EXP_SRCS:.c=.uta.o)
	$(CC) $(TEST_QUERY_EXP_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_response_cache-asan: $(RESPONSE_CACHE_TEST_SRCS:.c=.uta.o)
	$(CC) $(RESPONSE_CACHE_TEST_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_vulnerability_fixes-asan: $(VULN_TEST_SRCS:.c=.uta.o)
	$(CC) $(VULN_TEST_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_catalog_zone_engine-asan: $(TEST_CATALOG_SRCS:.c=.uta.o)
	$(CC) $(TEST_CATALOG_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_snapshot_sandbox_engine-asan: $(TEST_SANDBOX_SRCS:.c=.uta.o)
	$(CC) $(TEST_SANDBOX_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_dag_tools-asan: $(TEST_DAG_TOOLS_SRCS:.c=.uta.o)
	$(CC) $(TEST_DAG_TOOLS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto   -lz $(IDN_LDFLAGS)

test_dag_iter-asan: $(TEST_DAG_ITER_SRCS:.c=.uta.o)
	$(CC) $(TEST_DAG_ITER_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto   -lz $(IDN_LDFLAGS)

test_dnsqps-asan: $(TEST_DNSQPS_SRCS)
	$(CC_DEPS) $(UT_ASAN_CFLAGS) $(DQ_XDP_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSQPS_SRCS) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto -lz $(DQ_XDP_LIBS)

test_dq_plat-asan: $(TEST_DQ_PLAT_SRCS)
	$(CC_DEPS) $(UT_ASAN_CFLAGS) $(TEST_DQ_PLAT_SRCS) -o $@ $(UT_ASAN_LDFLAGS)

test_dnsswarm-asan: $(TEST_DNSSWARM_SRCS)
	$(CC_DEPS) $(UT_ASAN_CFLAGS) -DKARIDNS_UNIT_TEST=1 -I. $(TEST_DNSSWARM_SRCS) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto -lz

test_dag_format-asan: $(TEST_DAGFORMAT_SRCS:.c=.uta.o)
	$(CC) $(TEST_DAGFORMAT_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto   -lz $(IDN_LDFLAGS)

test_coverage_sweep-asan: $(TEST_COV_SWEEP_SRCS:.c=.uta.o)
	$(CC) $(TEST_COV_SWEEP_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

test_coverage_sweep_dag-asan: $(TEST_COV_SWEEP_DAG_SRCS:.c=.uta.o)
	$(CC) $(TEST_COV_SWEEP_DAG_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto   -lz $(IDN_LDFLAGS)

test_coverage_sweep_net-asan: $(TEST_COV_SWEEP_NET_SRCS:.c=.uta.o)
	$(CC) $(TEST_COV_SWEEP_NET_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

test_coverage_sweep_tools-asan: $(TEST_COV_SWEEP_TOOLS_SRCS:.c=.uta.o)
	$(CC) $(TEST_COV_SWEEP_TOOLS_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lssl -lcrypto

test_dag_reassembly-asan: $(TEST_DAGREASM_SRCS:.c=.utn.o)
	$(CC) $(TEST_DAGREASM_SRCS:.c=.utn.o) -o $@ $(UT_ASAN_LDFLAGS)

test_server_core-asan: $(TEST_SERVER_CORE_SRCS:.c=.uta.o)
	$(CC) $(TEST_SERVER_CORE_SRCS:.c=.uta.o) -o $@ $(UT_ASAN_LDFLAGS) -lcrypto

UT_ASAN_BINS = test_child_sup-asan test_tls-asan test_tls_link-asan test_tls_bell-asan test_tls_peer-asan test_tls_client-asan test_tls_proxy-asan test_tls_msg-asan test_dns_diag-asan test_mem_advice-asan test_said_once-asan test_cidr-asan test_tinydns_parser-asan test_asan_overflow-asan test_conf_include-asan test_config_directives-asan test_acl_match-asan test_listen_on-asan test_xfr_opts-asan test_server_stmt-asan test_wire_helpers-asan test_zone_image-asan test_zone_parser_paths-asan test_tinydns_paths-asan test_sig0_sign-asan test_dnssec_key-asan test_zone_canon-asan test_zone_krs-asan test_zone_sign-asan test_snapshot_rebuild-asan test_repl_pub-asan test_repl_sub-asan test_dnssec_proofs-asan test_deleg-asan test_query_engine_protocol-asan test_dag_format-asan test_dag_iter-asan test_dag_reassembly-asan test_hash_table-asan test_epoch_rcu-asan test_dnstap_engine-asan test_tapstat-asan test_edns_ecs_engine-asan test_rfc_vectors-asan test_dynamic_update_engine-asan test_axfr_ixfr_engine-asan test_rrl_engine-asan test_query_engine_expanded-asan test_response_cache-asan test_vulnerability_fixes-asan test_catalog_zone_engine-asan test_snapshot_sandbox_engine-asan test_dag_tools-asan test_coverage_sweep_net-asan test_server_core-asan test_db_stream-asan test_pdns_reader-asan test_presigned-asan test_zone_text-asan test_zone_import-asan test_db_supervisor-asan test_plugin_msg-asan test_db_sqlite3-asan test_db_registry-asan test_zone_dir-asan test_park-asan test_db_fetch-asan test_park_worker-asan test_db_pgsql-asan test_db_store-asan test_xfr_store-asan test_store-asan test_store_status-asan test_dnsqps-asan test_ctl_wire-asan test_ctl_crypto-asan test_ctl_proto-asan test_ctl_transport-asan test_karictl_remote-asan test_ctrl_sup-asan test_ctrl_serve-asan test_ctrl_repl-asan test_ctrl_sub-asan test_ctrl_kcw-asan test_ctrl_enc-asan test_ctrl_client-asan test_ctrl_tx-asan test_ctrl_json-asan test_ctrl_state-asan test_ctl_txrec-asan test_ctl_kcw-asan test_ctl_kcr-asan test_ctl_kca-asan test_repl_manifest-asan test_ctrl_feed-asan test_ctrl_ages-asan test_ctrl_bulk-asan test_karictl_report-asan test_error_codes-asan test_dq_plat-asan test_dnsswarm-asan test_crash_record-asan test_update_queue-asan

# the binaries alone (tests/run_all_suite.sh --asan runs them in parallel); make -j builds them in parallel
unit-test-bins-asan: $(UT_ASAN_BINS)

unit-tests-asan: $(UT_ASAN_BINS)
	@rc=0; for t in $(UT_ASAN_BINS); do \
	  echo "=== $$t"; \
	  ASAN_OPTIONS="detect_leaks=$(UT_ASAN_LEAKS):abort_on_error=0:print_summary=1" \
	  UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" sh tests/run_unit_with_watchdog.sh "`UT_TIMEOUT=$(UT_TIMEOUT) UT_TIMEOUT_LONG=$(UT_TIMEOUT_LONG) sh tests/ut_limit.sh $$t`" ./$$t || { echo "*** FAILED: $$t"; rc=1; }; \
	done; exit $$rc

# --- Portable subset: unit tests that build and run on Linux/macOS without FreeBSD-only APIs
# (no kqueue / Capsicum). Used by the cross-OS CI jobs; the server-core tests need FreeBSD.
UT_PORTABLE_TESTS = check-layers karicheck_matrix_test dns_diag_test mem_advice_test said_once_test cidr_test tinydns_test asan_test include_test config_directives_test wire_helpers_test zone_parser_paths_test sig0_sign_test dnssec_key_test zone_canon_test zone_krs_test zone_sign_test deleg_test tinydns_paths_test dag_format_test dag_iter_test dag_reassembly_test dnstap_test edns_ecs_test rrl_test rfc_vectors_test dag_tools_test dnsqps_test ctl_wire_test ctl_crypto_test ctl_proto_test ctl_transport_test karictl_remote_test ctrl_client_test ctrl_json_test ctrl_state_test ctl_txrec_test ctl_kcw_test ctl_kcr_test ctl_kca_test ctrl_feed_test ctrl_ages_test ctrl_bulk_test karictl_report_test error_codes_test dq_plat_test dnsswarm_test
UT_PORTABLE_ASAN_BINS = test_dns_diag-asan test_mem_advice-asan test_said_once-asan test_cidr-asan test_tinydns_parser-asan test_asan_overflow-asan test_conf_include-asan test_config_directives-asan test_acl_match-asan test_listen_on-asan test_xfr_opts-asan test_server_stmt-asan test_wire_helpers-asan test_zone_parser_paths-asan test_tinydns_paths-asan test_sig0_sign-asan test_dnssec_key-asan test_zone_canon-asan test_zone_krs-asan test_zone_sign-asan test_deleg-asan test_dag_format-asan test_dag_iter-asan test_dag_reassembly-asan test_dnstap_engine-asan test_edns_ecs_engine-asan test_rrl_engine-asan test_rfc_vectors-asan test_dag_tools-asan test_dnsqps-asan test_ctl_wire-asan test_ctl_crypto-asan test_ctl_proto-asan test_ctl_transport-asan test_karictl_remote-asan test_ctrl_client-asan test_ctrl_json-asan test_ctrl_state-asan test_ctl_txrec-asan test_ctl_kcw-asan test_ctl_kcr-asan test_ctl_kca-asan test_ctrl_feed-asan test_ctrl_ages-asan test_ctrl_bulk-asan test_karictl_report-asan test_error_codes-asan test_dq_plat-asan test_dnsswarm-asan

karicheck_matrix_test: karicheck
	sh tests/run_karicheck_matrix_test.sh

unit-tests-portable: $(UT_PORTABLE_TESTS)

unit-tests-portable-asan: $(UT_PORTABLE_ASAN_BINS)
	@rc=0; for t in $(UT_PORTABLE_ASAN_BINS); do \
	  echo "=== $$t"; \
	  ASAN_OPTIONS="detect_leaks=$(UT_ASAN_LEAKS):abort_on_error=0:print_summary=1" \
	  UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" ./$$t || { echo "*** FAILED: $$t"; rc=1; }; \
	done; exit $$rc

test: $(TARGET) $(DAG_TARGET) $(KARICTL_TARGET) karicheck
	@sh tests/run_all_suite.sh

test-all: test

# --- Code Coverage (Clang Source-Based Instrumentation) ---
# Prefer the versioned LLVM tools matching the compiler (e.g. llvm-cov19 from the
# llvm19 / llvm19-lite package): FreeBSD 15's base llvm-cov aborts in "show"
# ("Option 'o' registered more than once"). Falls back to the unversioned tools.
LLVM_TOOL_SUFFIX != v=$$(clang --version 2>/dev/null | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p' | head -n 1); if [ -n "$$v" ] && command -v llvm-cov$$v >/dev/null 2>&1 && command -v llvm-profdata$$v >/dev/null 2>&1; then echo $$v; fi
LLVM_PROFDATA ?= llvm-profdata$(LLVM_TOOL_SUFFIX)
LLVM_COV      ?= llvm-cov$(LLVM_TOOL_SUFFIX)

# Continuous-mode profiling (LLVM "%c"): the profile file is mmap'ed at process start -- while the process is
# still root -- and counters are updated IN PLACE. Processes that later drop privileges, enter Capsicum or leave
# through _exit() (all karidns backend/worker/router children) still contribute coverage. The default
# write-at-exit mode can never record them: after cap_enter() the profile runtime cannot open its output file,
# which is why src/server/query/dns_query_engine.c / src/server/xfr/dns_axfr_ixfr.c / src/server/core/dns_snapshot_rcu.c stayed at their unit-test-only numbers
# even though ~70 integration tests exercise them. All processes forked from one instance share one mapping.
# Set COV_CONTINUOUS=0 to fall back to classic mode if the toolchain lacks continuous-mode support.
COV_CONTINUOUS ?= 1
COV_CONT_CFLAGS_1 = -mllvm -runtime-counter-relocation=true
COV_CONT_CFLAGS_0 =
COV_PROFILE_PAT_1 = cov_%c%m.profraw
COV_PROFILE_PAT_0 = karidns_%p_%m.profraw
# B11c: karidns clears the environment before it starts the loader (src/server/dbsync/dns_db_supervisor.c), so LLVM_PROFILE_FILE never reaches the
# loader the integration tests run.  The instrumented loader therefore gets its profile file name compiled in (clang
# -fprofile-instr-generate=FILE; the environment still wins when it is set, as in --dump runs), one file per process (%p): the
# loader runs as other users than root, which cannot write a file another user created.
COV_DBL_PAT_1 = cov_dbloader_%p%c.profraw
COV_DBL_PAT_0 = karidns_dbloader_%p_%m.profraw
# The same for karidns-ctrl and karidns-ctrl-tx, which the manager starts without an environment and in "/" (src/server/core/dns_child_sup.c).  Without a name of its own
# their profile was lost: it was to be written at the end, in capability mode, where no file can be opened, and the runtime said so in the log of the server.
# CTRL_PROFILE stands behind LDFLAGS in their rules, because the last of these options counts; it is empty in every other build
COV_CTRL_PAT_1 = cov_ctrl_%p%c.profraw
COV_CTRL_PAT_0 = karidns_ctrl_%p_%m.profraw
COV_CTRL_PROFILE = CTRL_PROFILE="-fprofile-instr-generate=$$(pwd)/$(COV_DIR)/$(COV_CTRL_PAT_$(COV_CONTINUOUS))"
# COV_CFLAGS reaches the inner make inside double quotes (CFLAGS="$(COV_CFLAGS)" below), which eat one level of backslashes
COV_VERSION_DEF = -DKARIDNS_VERSION=\\\"$(VERSION)\\\"
COV_CFLAGS  = $(COV_CONT_CFLAGS_$(COV_CONTINUOUS)) -Wno-unused-command-line-argument -fprofile-instr-generate -fcoverage-mapping -DKARIDNS_COVERAGE_LINKAGE -DKARIDNS_TEST_EVICT -O0 -g -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -Wall -Wextra -std=c11 -fPIE $(COV_VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(IDN_CFLAGS) $(SRC_INC_FLAGS)
COV_LDFLAGS = -fprofile-instr-generate -pthread -lm $(BREW_LDFLAGS) $(DARWIN_LDFLAGS) $(HARDEN_LDFLAGS)
COV_DIR     = coverage_raw
# Parallel jobs for the coverage build and for the test suite (tests/run_all_suite.sh -j:
# every test gets its own port window and temporary directory; tests registered "serial"
# run alone afterwards, see tests/TEST_MATRIX.md).
COV_JOBS != (sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 2) | head -n 1
# Suites that only exercise ASan/TSan/libFuzzer binaries. Those binaries are not
# coverage-instrumented, so the suites add ~5 minutes and no coverage.  Where CI runs them instead: run_sanitizer_smoke_test
# in build-and-test of .github/workflows/freebsd.yml, run_rcu_tsan_test and run_rcu_tsan_units_test in its job tsan; run_stress_test and
# run_fuzz_smoke_test in no CI job (the sanitizer smoke test runs the fuzz harnesses on their seeds).
COV_SUITE_EXCLUDE ?= run_sanitizer_smoke_test,run_stress_test,run_rcu_tsan_test,run_rcu_tsan_units_test,run_fuzz_smoke_test
# More options of tests/run_all_suite.sh for coverage-run (CI: --skip-allow tests/ci_skip_allow.txt)
COV_SUITE_OPTS ?=
COV_HTML_DIR = coverage_html
COV_DATA    = coverage.profdata
# CI runs the suite in parts, one per VM (.github/workflows/ci.yml, tests/TEST_MATRIX.md "Shards"): make coverage-run COV_SHARD=I/N runs part I of N
# (tests/run_all_suite.sh --shard, with --pg-clusters: one PostgreSQL per slot) and replays the fuzz corpora in part 1 only; make coverage-shard-merge
# turns its raw profiles into COV_SHARD_PROFDATA; a later job merges the parts (coverage-merge-shards, COV_SHARD_DATA) and makes the report from the
# result (coverage-report COV_FROM_SHARDS=1).  Empty COV_SHARD: make coverage as it always was.
COV_SHARD ?=
COV_SHARD_PROFDATA ?= coverage_shard.profdata
COV_SHARD_DIR ?= coverage_shards
COV_SHARD_DATA ?= $(COV_SHARD_DIR)/*.profdata
COV_FROM_SHARDS ?=

COV_FUZZ_DIR = coverage_fuzz
COV_FUZZ_CFLAGS = -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -fprofile-instr-generate -fcoverage-mapping -DKARIDNS_COVERAGE_LINKAGE -DKARIDNS_TEST_EVICT -O0 -g -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -Wall -Wextra -std=c11 -fPIE $(VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(IDN_CFLAGS) $(SRC_INC_FLAGS)
COV_FUZZ_LDFLAGS = -fsanitize=fuzzer,address,undefined -fprofile-instr-generate $(LDFLAGS)

COV_FUZZ_BINS  = $(COV_FUZZ_DIR)/fuzz_dns_wire $(COV_FUZZ_DIR)/fuzz_dns_server_core
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_query_engine $(COV_FUZZ_DIR)/fuzz_xfr_packet $(COV_FUZZ_DIR)/fuzz_dynamic_update
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_zone_image_validate $(COV_FUZZ_DIR)/fuzz_zone_krs $(COV_FUZZ_DIR)/fuzz_zone_krd $(COV_FUZZ_DIR)/fuzz_krm $(COV_FUZZ_DIR)/fuzz_zone_settings
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_db_stream $(COV_FUZZ_DIR)/fuzz_db_image_frames
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_pdns_content $(COV_FUZZ_DIR)/fuzz_pdns_metadata $(COV_FUZZ_DIR)/fuzz_nsec3_rebuild $(COV_FUZZ_DIR)/fuzz_pdns_catalog
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_alias_response $(COV_FUZZ_DIR)/fuzz_db_checkline $(COV_FUZZ_DIR)/fuzz_db_logline $(COV_FUZZ_DIR)/fuzz_plugin_msg
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_forward_response
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_xfr_state $(COV_FUZZ_DIR)/fuzz_ipc_frame $(COV_FUZZ_DIR)/fuzz_ip_text $(COV_FUZZ_DIR)/fuzz_deleg
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_tls_frames_backend $(COV_FUZZ_DIR)/fuzz_tls_frames_proxy $(COV_FUZZ_DIR)/fuzz_tls_peer_frames
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_json_escape $(COV_FUZZ_DIR)/fuzz_zone_changes $(COV_FUZZ_DIR)/fuzz_zone_text $(COV_FUZZ_DIR)/fuzz_zone_parser $(COV_FUZZ_DIR)/fuzz_conf_parser $(COV_FUZZ_DIR)/fuzz_zone_image
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_tsig_sign $(COV_FUZZ_DIR)/fuzz_dag_response
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_tsig_verify $(COV_FUZZ_DIR)/fuzz_dag_hash
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_dag_chunked_http $(COV_FUZZ_DIR)/fuzz_dag_rdata_yaml
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_dag_axfr_stream $(COV_FUZZ_DIR)/fuzz_dag_cli_args
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_dag_batch_file $(COV_FUZZ_DIR)/fuzz_dag_replay_pcap_reader
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_dag_replay_diff $(COV_FUZZ_DIR)/fuzz_dag_tcp_reassembly
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_dag_iter_classify
COV_FUZZ_BINS += $(COV_FUZZ_DIR)/fuzz_ctl_wire $(COV_FUZZ_DIR)/fuzz_ctl_hs $(COV_FUZZ_DIR)/fuzz_ctl_data $(COV_FUZZ_DIR)/fuzz_ctl_txrec $(COV_FUZZ_DIR)/fuzz_ctrl_json $(COV_FUZZ_DIR)/fuzz_ctrl_state $(COV_FUZZ_DIR)/fuzz_ctrl_admin $(COV_FUZZ_DIR)/fuzz_ctrl_kcw_backend $(COV_FUZZ_DIR)/fuzz_ctrl_kcw_daemon $(COV_FUZZ_DIR)/fuzz_ctrl_kcr_backend $(COV_FUZZ_DIR)/fuzz_ctrl_kcr_daemon $(COV_FUZZ_DIR)/fuzz_ctrl_kca_backend $(COV_FUZZ_DIR)/fuzz_ctrl_obj $(COV_FUZZ_DIR)/fuzz_ctrl_sub

COV_FUZZ_OBJS  = -object=$(COV_FUZZ_DIR)/fuzz_dns_wire -object=$(COV_FUZZ_DIR)/fuzz_dns_server_core
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_query_engine -object=$(COV_FUZZ_DIR)/fuzz_xfr_packet -object=$(COV_FUZZ_DIR)/fuzz_dynamic_update
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_zone_image_validate -object=$(COV_FUZZ_DIR)/fuzz_zone_krs -object=$(COV_FUZZ_DIR)/fuzz_zone_krd -object=$(COV_FUZZ_DIR)/fuzz_krm -object=$(COV_FUZZ_DIR)/fuzz_zone_settings
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_db_stream -object=$(COV_FUZZ_DIR)/fuzz_db_image_frames
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_pdns_content -object=$(COV_FUZZ_DIR)/fuzz_pdns_metadata -object=$(COV_FUZZ_DIR)/fuzz_nsec3_rebuild -object=$(COV_FUZZ_DIR)/fuzz_pdns_catalog
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_alias_response -object=$(COV_FUZZ_DIR)/fuzz_db_checkline -object=$(COV_FUZZ_DIR)/fuzz_db_logline -object=$(COV_FUZZ_DIR)/fuzz_plugin_msg
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_forward_response
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_xfr_state -object=$(COV_FUZZ_DIR)/fuzz_ipc_frame -object=$(COV_FUZZ_DIR)/fuzz_ip_text -object=$(COV_FUZZ_DIR)/fuzz_deleg
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_tls_frames_backend -object=$(COV_FUZZ_DIR)/fuzz_tls_frames_proxy -object=$(COV_FUZZ_DIR)/fuzz_tls_peer_frames
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_json_escape -object=$(COV_FUZZ_DIR)/fuzz_zone_changes -object=$(COV_FUZZ_DIR)/fuzz_zone_text -object=$(COV_FUZZ_DIR)/fuzz_zone_parser -object=$(COV_FUZZ_DIR)/fuzz_conf_parser -object=$(COV_FUZZ_DIR)/fuzz_zone_image
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_tsig_sign -object=$(COV_FUZZ_DIR)/fuzz_dag_response
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_tsig_verify -object=$(COV_FUZZ_DIR)/fuzz_dag_hash
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_dag_chunked_http -object=$(COV_FUZZ_DIR)/fuzz_dag_rdata_yaml
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_dag_axfr_stream -object=$(COV_FUZZ_DIR)/fuzz_dag_cli_args
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_dag_batch_file -object=$(COV_FUZZ_DIR)/fuzz_dag_replay_pcap_reader
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_dag_replay_diff -object=$(COV_FUZZ_DIR)/fuzz_dag_tcp_reassembly
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_dag_iter_classify
COV_FUZZ_OBJS += -object=$(COV_FUZZ_DIR)/fuzz_ctl_wire -object=$(COV_FUZZ_DIR)/fuzz_ctl_hs -object=$(COV_FUZZ_DIR)/fuzz_ctl_data -object=$(COV_FUZZ_DIR)/fuzz_ctl_txrec -object=$(COV_FUZZ_DIR)/fuzz_ctrl_json -object=$(COV_FUZZ_DIR)/fuzz_ctrl_state -object=$(COV_FUZZ_DIR)/fuzz_ctrl_admin -object=$(COV_FUZZ_DIR)/fuzz_ctrl_kcw_backend -object=$(COV_FUZZ_DIR)/fuzz_ctrl_kcw_daemon -object=$(COV_FUZZ_DIR)/fuzz_ctrl_kcr_backend -object=$(COV_FUZZ_DIR)/fuzz_ctrl_kcr_daemon -object=$(COV_FUZZ_DIR)/fuzz_ctrl_kca_backend -object=$(COV_FUZZ_DIR)/fuzz_ctrl_obj -object=$(COV_FUZZ_DIR)/fuzz_ctrl_sub

$(COV_FUZZ_DIR)/fuzz_dns_wire: $(FUZZ_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctl_wire: $(FUZZ_CTL_WIRE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTL_WIRE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctl_hs: $(FUZZ_CTL_HS_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTL_HS_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctl_data: $(FUZZ_CTL_DATA_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTL_DATA_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_dns_server_core: $(FUZZ_CORE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CORE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_query_engine: $(FUZZ_QUERY_ENGINE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_QUERY_ENGINE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_zone_image_validate: $(FUZZ_ZONE_IMAGE_VALIDATE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_IMAGE_VALIDATE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_xfr_packet: $(FUZZ_XFR_PACKET_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_XFR_PACKET_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_db_stream: $(FUZZ_DB_STREAM_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DB_STREAM_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_db_image_frames: $(FUZZ_DB_IMAGE_FRAMES_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DB_IMAGE_FRAMES_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_pdns_content: $(FUZZ_PDNS_CONTENT_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_PDNS_CONTENT_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_nsec3_rebuild: $(FUZZ_NSEC3_REBUILD_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_NSEC3_REBUILD_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_pdns_catalog: $(FUZZ_PDNS_CATALOG_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_PDNS_CATALOG_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_alias_response: $(FUZZ_ALIAS_RESPONSE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ALIAS_RESPONSE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_forward_response: $(FUZZ_FORWARD_RESPONSE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_FORWARD_RESPONSE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_db_logline: $(FUZZ_DB_LOGLINE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DB_LOGLINE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_plugin_msg: $(FUZZ_PLUGIN_MSG_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_PLUGIN_MSG_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_db_checkline: $(FUZZ_DB_CHECKLINE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DB_CHECKLINE_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto

$(COV_FUZZ_DIR)/fuzz_pdns_metadata: $(FUZZ_PDNS_METADATA_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_PDNS_METADATA_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_dynamic_update: $(FUZZ_DYNAMIC_UPDATE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DYNAMIC_UPDATE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_zone_parser: $(FUZZ_ZONE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_zone_image: $(FUZZ_ZONE_IMAGE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_IMAGE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_zone_krs: $(FUZZ_KRS_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_KRS_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_zone_krd: $(FUZZ_KRD_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_KRD_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_krm: $(FUZZ_KRM_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_KRM_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_zone_settings: $(FUZZ_ZONE_SETTINGS_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_SETTINGS_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_xfr_state: $(FUZZ_XFR_STATE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_XFR_STATE_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_ipc_frame: $(FUZZ_IPC_FRAME_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_IPC_FRAME_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_ctl_txrec: $(FUZZ_CTL_TXREC_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTL_TXREC_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_ctrl_json: $(FUZZ_CTRL_JSON_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_JSON_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_ctrl_state: $(FUZZ_CTRL_STATE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_STATE_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctrl_admin: $(FUZZ_CTRL_ADMIN_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_ADMIN_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lz

$(COV_FUZZ_DIR)/fuzz_ctrl_kcw_backend: $(FUZZ_CTRL_KCW_BACKEND_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_KCW_BACKEND_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctrl_kcw_daemon: $(FUZZ_CTRL_KCW_DAEMON_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_KCW_DAEMON_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_ctrl_kcr_backend: $(FUZZ_CTRL_KCR_BACKEND_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_KCR_BACKEND_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_ctrl_kca_backend: $(FUZZ_CTRL_KCA_BACKEND_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_KCA_BACKEND_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_ctrl_kcr_daemon: $(FUZZ_CTRL_KCR_DAEMON_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_KCR_DAEMON_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lz

$(COV_FUZZ_DIR)/fuzz_ctrl_obj: $(FUZZ_CTRL_OBJ_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_OBJ_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lz

$(COV_FUZZ_DIR)/fuzz_ctrl_sub: $(FUZZ_CTRL_SUB_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CTRL_SUB_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lz

$(COV_FUZZ_DIR)/fuzz_tls_frames_backend: $(FUZZ_TLS_BACKEND_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_TLS_BACKEND_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_tls_frames_proxy: $(FUZZ_TLS_PROXY_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_TLS_PROXY_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_tls_peer_frames: $(FUZZ_TLS_PEER_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_TLS_PEER_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_json_escape: $(FUZZ_JSON_ESCAPE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_JSON_ESCAPE_SRCS) $(COV_FUZZ_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_ip_text: $(FUZZ_IP_TEXT_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_IP_TEXT_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_deleg: $(FUZZ_DELEG_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DELEG_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_zone_changes: $(FUZZ_ZONE_CHANGES_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_CHANGES_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto -lpthread -lm

$(COV_FUZZ_DIR)/fuzz_zone_text: $(FUZZ_ZONE_TEXT_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_ZONE_TEXT_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_conf_parser: $(FUZZ_CONF_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_CONF_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_tsig_sign: $(FUZZ_TSIG_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_TSIG_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_dag_response: $(FUZZ_DAG_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_tsig_verify: $(FUZZ_TSIG_VERIFY_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_TSIG_VERIFY_SRCS) $(COV_FUZZ_LDFLAGS) -lcrypto

$(COV_FUZZ_DIR)/fuzz_dag_iter_classify: $(FUZZ_DAG_ITER_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_ITER_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_hash: $(FUZZ_DAG_HASH_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_HASH_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_chunked_http: $(FUZZ_DAG_CHUNKED_HTTP_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_CHUNKED_HTTP_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_rdata_yaml: $(FUZZ_DAG_RDATA_YAML_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_RDATA_YAML_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_axfr_stream: $(FUZZ_DAG_AXFR_STREAM_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_AXFR_STREAM_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_cli_args: $(FUZZ_DAG_CLI_ARGS_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_CLI_ARGS_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_batch_file: $(FUZZ_DAG_BATCH_FILE_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_BATCH_FILE_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_replay_pcap_reader: $(FUZZ_DAG_REPLAY_PCAP_READER_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_REPLAY_PCAP_READER_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_replay_diff: $(FUZZ_DAG_REPLAY_DIFF_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_REPLAY_DIFF_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

$(COV_FUZZ_DIR)/fuzz_dag_tcp_reassembly: $(FUZZ_DAG_TCP_REASSEMBLY_SRCS)
	@mkdir -p $(COV_FUZZ_DIR)
	$(CC_DEPS) $(COV_FUZZ_CFLAGS) -o $@ $(FUZZ_DAG_TCP_REASSEMBLY_SRCS) $(COV_FUZZ_LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

coverage-fuzz-build: $(COV_FUZZ_BINS)

coverage-fuzz-run:
	@mkdir -p $(COV_DIR)
	@sh tests/coverage_fuzz_run.sh $(COV_DIR)

coverage-fuzz: coverage-fuzz-build coverage-fuzz-run

COV_BIN_OBJS  = -object=$(TARGET) -object=$(DAG_TARGET) -object=$(KARICTL_TARGET) -object=karicheck -object=karidns-signzone -object=$(DNSQPS_TARGET) -object=test_dnsqps -object=$(DNSSWARM_TARGET) -object=test_dnsswarm -object=test_dq_plat
COV_BIN_OBJS += -object=test_cidr -object=test_tinydns_parser -object=test_asan_overflow -object=test_conf_include
COV_BIN_OBJS += -object=test_dns_diag -object=test_mem_advice -object=test_karictl_report -object=test_error_codes -object=test_said_once -object=test_config_directives -object=test_acl_match -object=test_listen_on -object=test_xfr_opts -object=test_server_stmt -object=test_wire_helpers -object=test_zone_image -object=test_zone_parser_paths -object=test_tinydns_paths
COV_BIN_OBJS += -object=test_sig0_sign -object=test_dnssec_key -object=test_zone_canon -object=test_zone_krs -object=test_zone_sign -object=test_snapshot_rebuild -object=test_repl_pub -object=test_repl_sub -object=test_dnssec_proofs -object=test_deleg -object=test_dag_format -object=test_dag_iter
COV_BIN_OBJS += -object=test_dag_reassembly -object=test_query_engine_protocol -object=test_hash_table -object=test_epoch_rcu -object=test_dnstap_engine -object=test_tapstat -object=$(TAPSTAT_TARGET)
COV_BIN_OBJS += -object=test_edns_ecs_engine -object=test_rfc_vectors -object=test_dynamic_update_engine -object=test_axfr_ixfr_engine
COV_BIN_OBJS += -object=test_rrl_engine -object=test_query_engine_expanded -object=test_response_cache -object=test_vulnerability_fixes
COV_BIN_OBJS += -object=test_catalog_zone_engine -object=test_snapshot_sandbox_engine -object=test_dag_tools -object=test_server_core
COV_BIN_OBJS += -object=test_fi_parsers -object=test_fi_wire -object=test_fi_snapshot -object=test_fi_xfr -object=test_fi_misc -object=test_fi_dag
COV_BIN_OBJS += -object=karicheck-codelog -object=test_coverage_sweep_tools-codelog -object=test_coverage_sweep -object=test_coverage_sweep_dag -object=test_coverage_sweep_net -object=test_coverage_sweep_tools
COV_BIN_OBJS += -object=test_db_stream -object=test_db_registry -object=test_zone_dir -object=test_park -object=test_db_fetch -object=test_park_worker -object=test_store -object=test_db_store -object=test_xfr_store -object=test_store_status -object=test_pdns_reader -object=test_presigned -object=test_zone_text -object=test_zone_import -object=test_db_supervisor -object=test_plugin_msg -object=test_crash_record
COV_BIN_OBJS += -object=test_tls -object=test_tls_link -object=test_tls_bell -object=test_tls_peer -object=test_tls_client -object=test_tls_proxy -object=test_tls_msg -object=test_child_sup
COV_BIN_OBJS += -object=test_ctl_wire -object=test_ctl_crypto -object=test_ctl_proto -object=test_ctl_transport -object=test_ctl_txrec -object=test_ctl_kcw -object=test_ctl_kcr -object=test_ctl_kca -object=test_repl_manifest -object=test_ctrl_feed -object=test_ctrl_ages -object=test_ctrl_bulk -object=test_ctrl_state -object=test_ctrl_json -object=test_ctrl_tx -object=test_ctrl_client -object=test_ctrl_serve -object=test_ctrl_repl -object=test_ctrl_sub -object=test_ctrl_kcw -object=test_ctrl_enc -object=test_ctrl_sup -object=test_karictl_remote -object=test_update_queue
COV_PG_OBJ != [ -n "$(DBPG_HAVE)" ] && printf -- '-object=test_db_pgsql' || true
COV_BIN_OBJS += $(COV_PG_OBJ)
# B11c: the loader itself (src/db/karidns_dbloader.c, with the drivers the build host has) and the SQLite3 driver / loader unit test
COV_BIN_OBJS += -object=karidns-dbloader -object=test_db_sqlite3
# 0.6.0: karidns-zone (tools/admin/karidns_zone.c), run by tests/run_karidns_zone_test.sh and run_karidns_zone_pg_test.sh
COV_BIN_OBJS += -object=karidns-zone
COV_DB_DRIVERS != if [ -n "$(DBPG_HAVE)" ]; then echo "sqlite3 postgresql"; else echo sqlite3; fi
COV_BIN_OBJS += $(COV_FUZZ_OBJS)

coverage-clean:
	rm -rf $(COV_DIR) $(COV_HTML_DIR) $(COV_DATA) $(COV_FUZZ_DIR) default.profraw *.profraw coverage_suite.status

coverage-build:
	@echo "=== Building KariDNS & Test Suite with Profile Coverage ==="
	$(MAKE) clean
	$(MAKE) -j$(COV_JOBS) CC="clang" CFLAGS="$(COV_CFLAGS)" LDFLAGS="$(COV_LDFLAGS)" $(COV_CTRL_PROFILE) all karicheck karidns-signzone karicheck-codelog test_coverage_sweep_tools-codelog karidns-childtest
	$(MAKE) -j$(COV_JOBS) CC="clang" CFLAGS="$(COV_CFLAGS)" LDFLAGS="$(COV_LDFLAGS)" test_dns_diag test_child_sup test_tls test_tls_link test_tls_bell test_tls_peer test_tls_client test_tls_proxy test_tls_msg test_dq_plat test_mem_advice test_said_once test_cidr test_tinydns_parser test_asan_overflow test_conf_include test_config_directives test_acl_match test_listen_on test_xfr_opts test_server_stmt test_wire_helpers test_zone_image test_zone_parser_paths test_tinydns_paths test_sig0_sign test_dnssec_key test_zone_canon test_zone_krs test_zone_sign test_snapshot_rebuild test_repl_pub test_repl_sub test_dnssec_proofs test_deleg test_query_engine_protocol test_dag_format test_dag_iter test_dnsqps test_dag_reassembly test_hash_table test_epoch_rcu test_dnstap_engine test_tapstat test_edns_ecs_engine test_rfc_vectors test_dynamic_update_engine test_axfr_ixfr_engine test_rrl_engine test_query_engine_expanded test_response_cache test_vulnerability_fixes test_catalog_zone_engine test_snapshot_sandbox_engine test_dag_tools test_server_core test_fi_parsers test_fi_wire test_fi_snapshot test_fi_xfr test_fi_misc test_fi_dag test_coverage_sweep test_coverage_sweep_dag test_coverage_sweep_net test_coverage_sweep_tools test_db_pgsql test_db_sqlite3 test_db_stream test_db_registry test_zone_dir test_park test_db_fetch test_park_worker test_store test_db_store test_xfr_store test_store_status test_pdns_reader test_presigned test_zone_text test_zone_import test_db_supervisor test_plugin_msg test_ctl_wire test_ctl_crypto test_ctl_proto test_ctl_transport test_karictl_remote test_ctrl_sup test_ctrl_serve test_ctrl_repl test_ctrl_sub test_ctrl_kcw test_ctrl_enc test_ctrl_client test_ctrl_tx test_ctrl_json test_ctrl_state test_ctl_txrec test_ctl_kcw test_ctl_kcr test_ctl_kca test_repl_manifest test_ctrl_feed test_ctrl_ages test_ctrl_bulk test_karictl_report test_error_codes test_dnsswarm test_crash_record dns_tls_mock test_update_queue
	@# B11c: the loader the integration tests start, instrumented, with the sqlite3 and (when libpq is there) the postgresql driver
	$(MAKE) -j$(COV_JOBS) CC="clang" CFLAGS="$(COV_CFLAGS) -fprofile-instr-generate=$$(pwd)/$(COV_DIR)/$(COV_DBL_PAT_$(COV_CONTINUOUS))" LDFLAGS="$(COV_LDFLAGS) -fprofile-instr-generate=$$(pwd)/$(COV_DIR)/$(COV_DBL_PAT_$(COV_CONTINUOUS))" DB_DRIVERS="$(COV_DB_DRIVERS)" karidns-dbloader
	@# 0.6.0: karidns-zone, instrumented; it is an ordinary process and inherits LLVM_PROFILE_FILE from the test runner
	$(MAKE) -j$(COV_JOBS) CC="clang" CFLAGS="$(COV_CFLAGS)" LDFLAGS="$(COV_LDFLAGS)" DB_DRIVERS="$(COV_DB_DRIVERS)" karidns-zone
	$(MAKE) -j$(COV_JOBS) coverage-fuzz-build
	@# ASan builds some integration tests use (built here in parallel, instead of
	@# one by one in the middle of the suite)
	$(MAKE) -j$(COV_JOBS) asan tools-asan fuzz_dag

coverage-run:
	@echo "=== Executing Test Suite with Instrumentation ==="
	@mkdir -p $(COV_DIR)
	@chmod 1777 $(COV_DIR)
	@rm -f coverage_suite.status
	@shard_opts=''; [ -z "$(COV_SHARD)" ] || shard_opts="--shard $(COV_SHARD) --pg-clusters"; \
	KARI_SUITE_STATUS="$$(pwd)/coverage_suite.status" LLVM_PROFILE_FILE="$$(pwd)/$(COV_DIR)/$(COV_PROFILE_PAT_$(COV_CONTINUOUS))" sh tests/run_all_suite.sh -j $(COV_JOBS) --test-timeout 1200 --full-log --exclude "$(COV_SUITE_EXCLUDE)" $(COV_SUITE_OPTS) $$shard_opts || true
	@# A failing test does not stop the coverage run (the gate judges the numbers), but a suite that stopped before running its tests
	@# (no status file: e.g. a shell error while registering them) would only show up as very low coverage: fail here with the reason.
	@test -s coverage_suite.status || { echo "Error: tests/run_all_suite.sh stopped before it ran the tests (no coverage_suite.status); see its output above."; exit 1; }
	@grep -q '^total=[1-9]' coverage_suite.status || { echo "Error: tests/run_all_suite.sh ran no test: $$(cat coverage_suite.status)"; exit 1; }
	@echo "Test suite: $$(head -n 1 coverage_suite.status)"
	@# the fuzz corpus replay is the same on every part: part 1 does it (an empty COV_SHARD is the whole run)
	@case "$(COV_SHARD)" in ""|1/*) $(MAKE) coverage-fuzz-run || true ;; *) echo "(fuzz corpus replay: part 1 only)" ;; esac
	@echo "Profile files in $(COV_DIR): $$(ls $(COV_DIR) | wc -l | tr -d ' ') (continuous mode: one file per instrumented binary)"

# One part of a sharded run (COV_SHARD=I/N): its raw profiles merged into one indexed file, which is what the CI job hands to the merge job
coverage-shard-merge:
	@echo "=== Merging the Profile Data of this part ==="
	@command -v $(LLVM_PROFDATA) >/dev/null 2>&1 || { echo "Error: $(LLVM_PROFDATA) not found in PATH."; exit 1; }
	@ls $(COV_DIR)/*.profraw >/dev/null 2>&1 || { echo "Error: No profile data found in $(COV_DIR). Run 'make coverage-run' first."; exit 1; }
	@sh tests/coverage_merge.sh "$(LLVM_PROFDATA)" $(COV_DIR) $(COV_SHARD_PROFDATA)

# The parts merged: llvm-profdata adds the counters, so the result is the one a single run of every test would have written
coverage-merge-shards:
	@echo "=== Merging the Profile Data of the Parts ==="
	@command -v $(LLVM_PROFDATA) >/dev/null 2>&1 || { echo "Error: $(LLVM_PROFDATA) not found in PATH."; exit 1; }
	@ls $(COV_SHARD_DATA) >/dev/null 2>&1 || { echo "Error: No profile data of the parts found ($(COV_SHARD_DATA))."; exit 1; }
	@echo "Parts: $$(ls $(COV_SHARD_DATA) | wc -l | tr -d ' ')"
	$(LLVM_PROFDATA) merge -sparse $(COV_SHARD_DATA) -o $(COV_DATA)

coverage-report:
	@echo "=== Merging Profile Data & Generating Coverage Report ==="
	@command -v $(LLVM_PROFDATA) >/dev/null 2>&1 || { echo "Error: $(LLVM_PROFDATA) not found in PATH."; exit 1; }
	@# COV_FROM_SHARDS=1: $(COV_DATA) is there already (make coverage-merge-shards); no raw profiles on this host
	@if [ -n "$(COV_FROM_SHARDS)" ]; then test -s $(COV_DATA) || { echo "Error: $(COV_DATA) not found. Run 'make coverage-merge-shards' first."; exit 1; }; \
	else ls $(COV_DIR)/*.profraw >/dev/null 2>&1 || { echo "Error: No profile data found in $(COV_DIR). Run 'make coverage-run' first."; exit 1; }; \
	sh tests/coverage_merge.sh "$(LLVM_PROFDATA)" $(COV_DIR) $(COV_DATA) || exit 1; fi
	@mkdir -p $(COV_HTML_DIR)
	$(LLVM_COV) show $(TARGET) $(COV_BIN_OBJS) -instr-profile=$(COV_DATA) -format=html -output-dir=$(COV_HTML_DIR) -ignore-filename-regex="tests/|scratch/|old_patches/|third_party/" -show-line-counts-or-regions -show-branches=count
	@echo ""
	@echo "=== KariDNS & dag Integrated Engine Coverage Summary ==="
	$(LLVM_COV) report $(TARGET) $(COV_BIN_OBJS) -instr-profile=$(COV_DATA) -ignore-filename-regex="tests/|scratch/|old_patches/|third_party/"
	@echo ""
	@echo "Full HTML coverage report available at: $(COV_HTML_DIR)/index.html"
	@if [ -f tests/coverage_gate.pl ]; then perl tests/coverage_gate.pl --llvm-cov=$(LLVM_COV) --profdata=$(COV_DATA) --objects="$(COV_BIN_OBJS)" || true; fi

# The suite result of coverage-run: success only with failed=0.  It runs after the report, so that a failing test still leaves the
# coverage numbers (coverage-run keeps going past failing tests for that reason).
coverage-suite-check:
	@test -s coverage_suite.status || { echo "Error: no coverage_suite.status (run make coverage-run first)."; exit 1; }
	@if grep -q '^total=[0-9]* passed=[0-9]* failed=0 ' coverage_suite.status; then echo "Test suite: $$(head -n 1 coverage_suite.status)"; \
	else echo "Error: the test suite has failing tests: $$(head -n 1 coverage_suite.status)"; \
	     sed -n 's/^failed_tests=//p' coverage_suite.status | tr ' ' '\n' | sed 's/^/  FAILED: /'; exit 1; fi

# The same for a sharded run: the status files of all parts in $(COV_SHARD_DIR) (*.status): every part 1..N there once, every selected test run
# once (the totals add up to selected=), failed=0 in every part (tests/coverage_shards_check.sh)
# The list of the binaries of the coverage report, for tests/coverage_gate.pl (which runs it when it is not given --objects): one list for both
print-cov-bin-objs:
	@echo $(COV_BIN_OBJS)

coverage-suite-check-shards:
	@sh tests/coverage_shards_check.sh $(COV_SHARD_DIR)

# review Makefile [4]: one step after the other also under make -j (prerequisites would be free to run in parallel)
coverage:
	$(MAKE) coverage-clean
	$(MAKE) coverage-build
	$(MAKE) coverage-run
	$(MAKE) coverage-report
	$(MAKE) coverage-suite-check

BENCH_SERIALIZE_SRCS = $(WIRE_SRCS) src/lib/dns_utils.c src/lib/dns_log_front.c src/lib/dns_zone_parser.c src/lib/dns_tinydns_parser.c src/config/dns_config_parser.c src/lib/dns_diag.c src/lib/dns_cidr.c src/config/dns_tsig_acl.c
BENCH_SERIALIZE_OBJS = $(BENCH_SERIALIZE_SRCS:.c=.o)
bench_serialize: tests/bench_serialize.c $(BENCH_SERIALIZE_OBJS)
	$(CC_DEPS) $(CFLAGS) tests/bench_serialize.c $(BENCH_SERIALIZE_OBJS) -o bench_serialize $(LDFLAGS) -lssl -lcrypto -lz

BENCH_RRL_SRCS = src/server/query/dns_rrl.c $(CONF_ZFIRST_SRCS)
BENCH_RRL_OBJS = $(BENCH_RRL_SRCS:.c=.o)
bench_rrl: tests/bench_rrl.c $(BENCH_RRL_OBJS)
	$(CC_DEPS) $(CFLAGS) tests/bench_rrl.c $(BENCH_RRL_OBJS) -o bench_rrl $(LDFLAGS) -lssl -lcrypto -lz

# --- Installation (0.7, docs/building.md "Installing") ----------------------------------------------------------------------------------
# The one list of what is installed where: the package scripts (packaging/) stage through these targets with DESTDIR and take their file
# lists from the staged tree, and tests/run_install_test.sh compares the tree with tests/install_manifest.txt.  The directories come from
# config.mk (./configure --prefix, --sysconfdir, --libexecdir) with the defaults of configure; the others follow PREFIX and may be given on
# the command line (make install PREFIX=/opt/karidns, MANDIR=..., DESTDIR=/tmp/stage).  packaging/install.sh does the work: modes are set
# explicitly (BINMODE for the programs and scripts, default 0555), owner root only when run as root, configuration only as *.sample (an
# existing configuration is never overwritten), manual pages gzip'ed with MANCOMPRESS=yes (auto: yes on FreeBSD, as the ports do).  An
# install target never builds: build first (make; with DB_DRIVERS also make karidns-dbloader karidns-zone), as the user that owns the tree,
# then install.  Each target is one run of install.sh, which checks every file it is going to install before it copies the first one: a
# file that is not built stops it with nothing installed and the make target that builds it.
#   make install            the server and the tools (install-server, install-dag), and, when DB_DRIVERS is not empty, install-db; the
#                           manual pages and the manuals of the same programs (install-man, install-docs)
#   make install-server     karidns, karidns-tls, karictl, karicheck, karidns-tapstat, the rc script, the sample configuration and zone
#   make install-dag        dag, dnsqps and dnsswarm (the client tools; the dag packages of Linux, macOS and Homebrew)
#   make install-db         karidns-dbloader, karidns-zone and the SQL files of the drivers in DB_DRIVERS
#   make install-db-sql     those SQL files alone
#   make install-signer     karidns-signer, install-webadmin: karidns-webadmin (Node.js; npm ci --omit=dev --ignore-scripts in signer/ or
#                           webadmin/ first); not part of make install
#   make install-webadmin-program   the program of karidns-webadmin without its wrapper, rc script and sample (the Debian package)
#   make install-man-X, install-docs-X   the pages and the manuals of X = server, dag, db, signer, webadmin
#   make uninstall, uninstall-X          remove what the install target puts there (a tree: the installed directory as it is), and the
#                                        directories of KariDNS left empty (INST_OWN: never bin, share/man/man8, ...)
PREFIX ?= /usr/local
SYSCONFDIR ?= $(PREFIX)/etc
LIBEXECDIR ?= $(PREFIX)/libexec
BINDIR ?= $(PREFIX)/bin
SBINDIR ?= $(PREFIX)/sbin
DATADIR ?= $(PREFIX)/share/karidns
DOCDIR ?= $(PREFIX)/share/doc/karidns
MANDIR ?= $(PREFIX)/share/man
RCDIR ?= $(PREFIX)/etc/rc.d
MANCOMPRESS ?= auto
BINMODE ?= 0555
KARI_INSTALL = MANCOMPRESS="$(MANCOMPRESS)" sh packaging/install.sh

# the directories that are KariDNS's own: uninstall removes them (and what is below them) when they are left empty, and no other directory.
# install.sh takes one only when its last component starts with "karidns" (DOCDIR=/usr/share/doc is not removed).
INST_OWN = owndir:-:$(SYSCONFDIR)/karidns owndir:-:$(DATADIR) owndir:-:$(DOCDIR) owndir:-:$(LIBEXECDIR)/karidns-signer \
	owndir:-:$(LIBEXECDIR)/karidns-webadmin
# /var/db/karidns: the directory the default zone store (karidns database { }, `store`) is made in, /var/db/karidns/store (src/config/dns_config_parser.h KARIDNS_DB_DEFAULT_STORE_DIR; the
# server makes only the last component, so without this directory the store is off).  Made by install (root, 0755), never removed by uninstall: the database files may live in it.
VARDB ?= /var/db/karidns
INST_VARDB = vardir:-:$(VARDB)
INST_SERVER = $(INST_VARDB) $(BINMODE):karidns:$(SBINDIR)/karidns $(BINMODE):karidns-tls:$(LIBEXECDIR)/karidns-tls $(BINMODE):karictl:$(BINDIR)/karictl $(BINMODE):karicheck:$(BINDIR)/karicheck \
	$(BINMODE):karidns-signzone:$(BINDIR)/karidns-signzone $(BINMODE):karidns-tapstat:$(BINDIR)/karidns-tapstat $(BINMODE):packaging/freebsd/rc.d/karidns:$(RCDIR)/karidns \
	0644:karidns.conf.sample:$(SYSCONFDIR)/karidns/karidns.conf.sample 0644:karictl.conf.sample:$(SYSCONFDIR)/karidns/karictl.conf.sample \
	0644:packaging/freebsd/zones/example.test.zone.sample:$(SYSCONFDIR)/karidns/zones/example.test.zone.sample $(INST_MONITORING)
# the scripts and configurations of docs/monitoring.md (0.8 B6)
INST_MONITORING = $(BINMODE):contrib/monitoring/karidns-probe.sh:$(DATADIR)/monitoring/karidns-probe.sh $(BINMODE):contrib/monitoring/karidns-alert.sh:$(DATADIR)/monitoring/karidns-alert.sh \
	$(BINMODE):contrib/monitoring/karidns-textfile.sh:$(DATADIR)/monitoring/karidns-textfile.sh 0444:contrib/monitoring/karidns-syslog.conf:$(DATADIR)/monitoring/karidns-syslog.conf \
	0444:contrib/monitoring/karidns-rules.yml:$(DATADIR)/monitoring/karidns-rules.yml 0444:contrib/monitoring/fluent-bit.conf:$(DATADIR)/monitoring/fluent-bit.conf \
	0444:contrib/monitoring/fluent-bit-parsers.conf:$(DATADIR)/monitoring/fluent-bit-parsers.conf
# the remote control channel (0.8 B1): a package of its own, not a part of `make install`
INST_CTRL = $(BINMODE):karidns-ctrl:$(BINDIR)/karidns-ctrl $(BINMODE):karidns-ctrl-tx:$(LIBEXECDIR)/karidns-ctrl-tx
INST_DAG = $(BINMODE):dag:$(BINDIR)/dag $(BINMODE):dnsqps:$(BINDIR)/dnsqps $(BINMODE):dnsswarm:$(BINDIR)/dnsswarm
INST_DB = $(BINMODE):karidns-dbloader:$(LIBEXECDIR)/karidns-dbloader $(BINMODE):karidns-zone:$(BINDIR)/karidns-zone
INST_DB_SQLITE3 = 0444:db/karidns_ext.sqlite3.sql:$(DATADIR)/db/karidns_ext.sqlite3.sql \
	0444:db/karidns_ext_v1_to_v2.sqlite3.sql:$(DATADIR)/db/karidns_ext_v1_to_v2.sqlite3.sql \
	0444:db/karidns_ext_signed_generation.sqlite3.sql:$(DATADIR)/db/karidns_ext_signed_generation.sqlite3.sql \
	0444:db/karidns_ext_key_algorithms.sqlite3.sql:$(DATADIR)/db/karidns_ext_key_algorithms.sqlite3.sql \
	0444:db/karidns_ext_last_warning.sqlite3.sql:$(DATADIR)/db/karidns_ext_last_warning.sqlite3.sql \
	0444:db/karidns_audit.sqlite3.sql:$(DATADIR)/db/karidns_audit.sqlite3.sql 0444:db/karidns_auth.sqlite3.sql:$(DATADIR)/db/karidns_auth.sqlite3.sql
INST_DB_PGSQL = 0444:db/karidns_ext.pgsql.sql:$(DATADIR)/db/karidns_ext.pgsql.sql 0444:db/karidns_ext_v1_to_v2.pgsql.sql:$(DATADIR)/db/karidns_ext_v1_to_v2.pgsql.sql \
	0444:db/karidns_loader_role.pgsql.sql:$(DATADIR)/db/karidns_loader_role.pgsql.sql 0444:db/karidns_writer_role.pgsql.sql:$(DATADIR)/db/karidns_writer_role.pgsql.sql \
	0444:db/karidns_api_role.pgsql.sql:$(DATADIR)/db/karidns_api_role.pgsql.sql 0444:db/karidns_check_role.pgsql.sql:$(DATADIR)/db/karidns_check_role.pgsql.sql \
	0444:db/karidns_signer_role.pgsql.sql:$(DATADIR)/db/karidns_signer_role.pgsql.sql
INST_SIGNER = $(BINMODE):packaging/freebsd/karidns-signer:$(SBINDIR)/karidns-signer $(BINMODE):packaging/freebsd/rc.d/karidns_signer:$(RCDIR)/karidns_signer \
	0644:karidns-signer.conf.sample:$(SYSCONFDIR)/karidns/karidns-signer.conf.sample \
	$(BINMODE):signer/bin/karidns-signer.js:$(LIBEXECDIR)/karidns-signer/signer/bin/karidns-signer.js tree:signer/lib:$(LIBEXECDIR)/karidns-signer/signer/lib \
	0444:signer/package.json:$(LIBEXECDIR)/karidns-signer/signer/package.json 0444:signer/package-lock.json:$(LIBEXECDIR)/karidns-signer/signer/package-lock.json \
	tree:node/lib:$(LIBEXECDIR)/karidns-signer/node/lib 0444:node/package.json:$(LIBEXECDIR)/karidns-signer/node/package.json \
	tree:signer/node_modules:$(LIBEXECDIR)/karidns-signer/node_modules
INST_WEBADMIN = $(BINMODE):packaging/freebsd/karidns-webadmin:$(SBINDIR)/karidns-webadmin $(BINMODE):packaging/freebsd/rc.d/karidns_webadmin:$(RCDIR)/karidns_webadmin \
	0644:karidns-webadmin.conf.sample:$(SYSCONFDIR)/karidns/karidns-webadmin.conf.sample \
	$(INST_WEBADMIN_PROGRAM)
# the program alone, without the wrapper, the rc script and the sample: what is the same on every system (packaging/linux/build_webadmin_deb.sh adds its own)
INST_WEBADMIN_PROGRAM = $(BINMODE):webadmin/bin/karidns-webadmin.js:$(LIBEXECDIR)/karidns-webadmin/webadmin/bin/karidns-webadmin.js tree:webadmin/lib:$(LIBEXECDIR)/karidns-webadmin/webadmin/lib \
	tree:webadmin/ui:$(LIBEXECDIR)/karidns-webadmin/webadmin/ui 0444:webadmin/package.json:$(LIBEXECDIR)/karidns-webadmin/webadmin/package.json \
	0444:webadmin/package-lock.json:$(LIBEXECDIR)/karidns-webadmin/webadmin/package-lock.json tree:node/lib:$(LIBEXECDIR)/karidns-webadmin/node/lib \
	0444:node/package.json:$(LIBEXECDIR)/karidns-webadmin/node/package.json tree:webadmin/node_modules:$(LIBEXECDIR)/karidns-webadmin/node_modules
INST_MAN_SERVER = man:man/karidns.8:$(MANDIR)/man8/karidns.8 man:man/karidns.conf.5:$(MANDIR)/man5/karidns.conf.5 man:man/karictl.8:$(MANDIR)/man8/karictl.8 \
	man:man/karicheck.8:$(MANDIR)/man8/karicheck.8 man:man/karidns-signzone.8:$(MANDIR)/man8/karidns-signzone.8 man:man/karidns-tapstat.1:$(MANDIR)/man1/karidns-tapstat.1
INST_MAN_DAG = man:man/dag.1:$(MANDIR)/man1/dag.1 man:man/dag-replay.1:$(MANDIR)/man1/dag-replay.1 man:man/dnsqps.1:$(MANDIR)/man1/dnsqps.1 man:man/dnsswarm.1:$(MANDIR)/man1/dnsswarm.1
INST_MAN_DB = man:man/karidns-dbloader.8:$(MANDIR)/man8/karidns-dbloader.8 man:man/karidns-zone.8:$(MANDIR)/man8/karidns-zone.8
INST_MAN_CTRL = man:man/karidns-ctrl.8:$(MANDIR)/man8/karidns-ctrl.8
INST_MAN_SIGNER = man:man/karidns-signer.8:$(MANDIR)/man8/karidns-signer.8
INST_MAN_WEBADMIN = man:man/karidns-webadmin.8:$(MANDIR)/man8/karidns-webadmin.8
INST_DOCS_SERVER = 0444:docs/karidns.md:$(DOCDIR)/karidns.md 0444:docs/karictl.md:$(DOCDIR)/karictl.md 0444:docs/karicheck.md:$(DOCDIR)/karicheck.md 0444:docs/errors.md:$(DOCDIR)/errors.md 0444:docs/monitoring.md:$(DOCDIR)/monitoring.md \
	0444:docs/karidns-signzone.md:$(DOCDIR)/karidns-signzone.md 0444:docs/karidns-tapstat.md:$(DOCDIR)/karidns-tapstat.md
INST_DOCS_DAG = 0444:docs/dag.md:$(DOCDIR)/dag.md 0444:docs/dag_replay.md:$(DOCDIR)/dag_replay.md 0444:docs/dnsqps.md:$(DOCDIR)/dnsqps.md 0444:docs/dnsswarm.md:$(DOCDIR)/dnsswarm.md
INST_DOCS_DB = 0444:docs/karidns-dbloader.md:$(DOCDIR)/karidns-dbloader.md 0444:docs/karidns-zone.md:$(DOCDIR)/karidns-zone.md
INST_DOCS_CTRL = 0444:docs/karidns-ctrl.md:$(DOCDIR)/karidns-ctrl.md
INST_DOCS_SIGNER = 0444:docs/karidns-signer.md:$(DOCDIR)/karidns-signer.md
INST_DOCS_WEBADMIN = 0444:docs/karidns-webadmin.md:$(DOCDIR)/karidns-webadmin.md 0444:docs/karidns-api.md:$(DOCDIR)/karidns-api.md \
	0444:docs/karidns-webadmin-gui.md:$(DOCDIR)/karidns-webadmin-gui.md 0444:docs/karidns-webadmin-gui-checklist.md:$(DOCDIR)/karidns-webadmin-gui-checklist.md

# Shell for the recipes that take the database parts (BSD make and GNU make have no common functions): $$a is install or uninstall, the
# entries so far are "$$@".  KARI_DB_SQL adds the SQL files of the drivers of DB_DRIVERS (the drivers the loader was built with:
# build_pkg.sh checks karidns-dbloader --drivers); KARI_DB adds the programs, pages and manuals too when DB_DRIVERS is not empty.
KARI_DB_SQL = for d in $(DB_DRIVERS); do case $$d in sqlite3) set -- "$$@" $(INST_DB_SQLITE3) ;; postgresql) set -- "$$@" $(INST_DB_PGSQL) ;; \
	*) echo "make: unknown driver '$$d' in DB_DRIVERS (sqlite3 postgresql)" >&2; exit 1 ;; esac; done
KARI_DB = if [ -n "$(DB_DRIVERS)" ]; then set -- "$$@" $(INST_DB) $(INST_MAN_DB) $(INST_DOCS_DB); $(KARI_DB_SQL); fi
KARI_DB_MAN = if [ -n "$(DB_DRIVERS)" ]; then set -- "$$@" $(INST_MAN_DB); fi
KARI_DB_DOCS = if [ -n "$(DB_DRIVERS)" ]; then set -- "$$@" $(INST_DOCS_DB); fi
KARI_RUN = $(KARI_INSTALL) $$a "$(DESTDIR)" "$$@"

.PHONY: install uninstall install-server uninstall-server install-dag uninstall-dag install-db uninstall-db install-signer uninstall-signer \
	install-webadmin uninstall-webadmin install-webadmin-program uninstall-webadmin-program install-db-sql uninstall-db-sql install-man uninstall-man install-docs uninstall-docs install-man-server uninstall-man-server \
	install-man-dag uninstall-man-dag install-man-db uninstall-man-db install-ctrl uninstall-ctrl install-man-ctrl uninstall-man-ctrl install-docs-ctrl uninstall-docs-ctrl install-man-signer uninstall-man-signer install-man-webadmin \
	uninstall-man-webadmin install-docs-server uninstall-docs-server install-docs-dag uninstall-docs-dag install-docs-db uninstall-docs-db \
	install-docs-signer uninstall-docs-signer install-docs-webadmin uninstall-docs-webadmin man

install uninstall:
	@set -e; a=$@; set -- $(INST_OWN) $(INST_SERVER) $(INST_DAG) $(INST_MAN_SERVER) $(INST_MAN_DAG) $(INST_DOCS_SERVER) $(INST_DOCS_DAG); \
	$(KARI_DB); $(KARI_RUN)
install-man uninstall-man:
	@set -e; a=$@; a=$${a%-man}; set -- $(INST_OWN) $(INST_MAN_SERVER) $(INST_MAN_DAG); $(KARI_DB_MAN); $(KARI_RUN)
install-docs uninstall-docs:
	@set -e; a=$@; a=$${a%-docs}; set -- $(INST_OWN) $(INST_DOCS_SERVER) $(INST_DOCS_DAG); $(KARI_DB_DOCS); $(KARI_RUN)
install-db uninstall-db:
	@set -e; a=$@; a=$${a%-db}; if [ -z "$(DB_DRIVERS)" ]; then echo "make: DB_DRIVERS is empty: no database parts to $$a" >&2; exit 1; fi; \
	set -- $(INST_OWN) $(INST_DB); $(KARI_DB_SQL); $(KARI_RUN)
install-server:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_SERVER)
uninstall-server:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_SERVER)
install-dag:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DAG)
uninstall-dag:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DAG)
install-signer:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_SIGNER)
uninstall-signer:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_SIGNER)
install-webadmin:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_WEBADMIN)
uninstall-webadmin:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_WEBADMIN)
install-webadmin-program:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_WEBADMIN_PROGRAM)
uninstall-webadmin-program:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_WEBADMIN_PROGRAM)
install-db-sql uninstall-db-sql:
	@set -e; a=$@; a=$${a%-db-sql}; set -- $(INST_OWN); $(KARI_DB_SQL); $(KARI_RUN)
install-man-server:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_SERVER)
uninstall-man-server:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_SERVER)
install-man-dag:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_DAG)
uninstall-man-dag:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_DAG)
install-man-db:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_DB)
uninstall-man-db:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_DB)
install-ctrl:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_CTRL)
uninstall-ctrl:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_CTRL)
install-man-ctrl:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_CTRL)
uninstall-man-ctrl:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_CTRL)
install-docs-ctrl:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_CTRL)
uninstall-docs-ctrl:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_CTRL)
install-man-signer:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_SIGNER)
uninstall-man-signer:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_SIGNER)
install-man-webadmin:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_MAN_WEBADMIN)
uninstall-man-webadmin:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_MAN_WEBADMIN)
install-docs-server:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_SERVER)
uninstall-docs-server:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_SERVER)
install-docs-dag:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_DAG)
uninstall-docs-dag:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_DAG)
install-docs-db:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_DB)
uninstall-docs-db:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_DB)
install-docs-signer:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_SIGNER)
uninstall-docs-signer:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_SIGNER)
install-docs-webadmin:
	@$(KARI_INSTALL) install "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_WEBADMIN)
uninstall-docs-webadmin:
	@$(KARI_INSTALL) uninstall "$(DESTDIR)" $(INST_OWN) $(INST_DOCS_WEBADMIN)

# make man: the manual pages in man/ again from docs/*.md (man/generate.sh, perl; run it after changing a manual and commit the pages:
# tests/run_md2man_test.sh fails when they are not fresh)
man:
	sh man/generate.sh

# make set-version V=x.y.z: the release number in VERSION and in the files that cannot read it (tools/set_version.sh, docs/RELEASING.md)
set-version:
	sh tools/set_version.sh $(V)

clean: clean-fuzz coverage-clean
	rm -f .kari-make.lock
	rm -f $(TARGET) $(TLS_TARGET) $(CTRL_TARGET) $(CTRL_TARGET)-test $(CTRL_TARGET)-short ctrl_forge ctrl_bulk_client ctrl_repl_client ctrl_sub_server $(CTRL_TX_TARGET) $(CTRL_TX_TARGET)-test karidns-tls-asan karidns-tls-tsan $(DAG_TARGET) $(KARICTL_TARGET) karicheck karidns-signzone karidns-signzone-asan karidns-signzone-tsan test_zone_sign-tsan $(TAPSTAT_TARGET) $(TAPSTAT_OBJS) karidns-tapstat-asan bench_serialize bench_rrl $(OBJS) $(DAG_OBJS) $(KARICTL_OBJS)
	@# karicheck's objects outside $(OBJS): an uninstrumented copy left here would be linked into the coverage build
	rm -f src/zone/dns_zone_lint.o src/db/dns_db_checkproto.o karicheck-codelog test_coverage_sweep_tools-codelog
	rm -f karidns-zone karidns-zone-asan karidns-asan karidns-childtest test_child_sup test_child_sup-asan test_child_sup-tsan test_tls test_tls-asan test_tls-tsan test_tls_link test_tls_link-asan test_tls_bell test_tls_bell-asan test_tls_bell-tsan test_tls_peer test_tls_peer-asan test_tls_peer-tsan test_tls_client test_tls_client-asan test_tls_client-tsan test_tls_proxy test_tls_proxy-asan test_tls_proxy-tsan test_tls_msg test_tls_msg-asan test_tls_msg-tsan karidns-tsan karidns-evict *.ev.o test_epoch_rcu-tsan test_zone_dir-tsan test_zone_dir test_park-tsan test_db_fetch-tsan test_server_core-tsan test_park_worker-tsan test_db_registry-tsan test_db_stream-tsan test_pdns_reader-tsan test_park test_db_fetch test_park_worker *.asan.o *.tsan.o test_asan_overflow test_conf_include test_config_directives test_acl_match test_listen_on test_xfr_opts test_server_stmt test_wire_helpers test_zone_image test_zone_parser_paths test_tinydns_paths test_sig0_sign test_dnssec_key test_zone_canon test_zone_krs test_zone_sign test_snapshot_rebuild test_repl_pub test_repl_sub test_dnssec_proofs test_deleg test_query_engine_protocol test_dag_format test_dag_iter test_dag_reassembly test_hash_table test_epoch_rcu test_dnstap_engine test_tapstat test_edns_ecs_engine test_rfc_vectors test_dynamic_update_engine test_axfr_ixfr_engine test_rrl_engine test_query_engine_expanded test_response_cache test_cidr test_tinydns_parser test_vulnerability_fixes test_catalog_zone_engine test_snapshot_sandbox_engine test_dag_tools test_server_core test_fi_parsers test_fi_wire test_fi_snapshot test_fi_xfr test_fi_misc test_fi_dag test_coverage_sweep test_coverage_sweep_dag test_coverage_sweep_net test_coverage_sweep_tools test_db_stream test_pdns_reader test_presigned test_zone_text test_zone_import test_db_supervisor test_plugin_msg test_db_sqlite3 test_db_registry test_db_pgsql karidns-dbloader karidns-dbloader-tsan karidns-dbloader-asan karidns-dbloader-evict tests/db/zone2sql tests/db/zone2kdb fake_dbloader test_store test_store-asan test_store-tsan test_said_once test_said_once-asan test_said_once-tsan test_db_store test_db_store-asan test_db_store-tsan test_xfr_store test_xfr_store-asan test_xfr_store-tsan test_response_cache-tsan test_repl_pub-tsan test_repl_sub-tsan test_store_status test_dns_diag test_mem_advice test_ctl_wire test_ctl_crypto test_ctl_proto test_ctl_transport test_karictl_remote test_karictl_remote-asan test_ctrl_sup test_ctrl_sup-asan test_ctrl_serve test_ctrl_repl test_ctrl_sub test_ctrl_sub-asan test_ctrl_kcw test_ctrl_enc test_ctrl_serve-asan test_ctrl_repl-asan test_ctrl_kcw-asan test_ctrl_enc-asan test_ctrl_client test_ctrl_client-asan test_ctrl_tx test_ctrl_tx-asan test_ctrl_json test_ctrl_json-asan test_ctrl_state test_ctrl_state-asan test_ctl_txrec test_ctl_kcw test_ctl_kcr test_ctl_kca test_repl_manifest test_repl_manifest-asan test_ctrl_feed test_ctrl_ages test_ctl_kcw-asan test_ctl_kcr-asan test_ctl_kca-asan test_ctrl_feed-asan test_ctrl_ages-asan test_ctrl_bulk test_ctrl_bulk-asan test_ctl_txrec-asan test_karictl_report test_error_codes test_crash_record test_update_queue test_update_queue-asan test_update_queue-tsan
	rm -f $(DNSQPS_TARGET) dns_tls_mock dnsqps-asan dnsqps-tsan test_dnsqps test_dnsqps-asan $(DNSQPS_OBJS) $(FUZZ_DNSQPS_RESP_TARGET) $(FUZZ_DNSQPS_ARGS_TARGET) $(FUZZ_DNSQPS_MSG_TARGET) $(FUZZ_DNSQPS_TCP_TARGET)
	rm -f $(DNSSWARM_TARGET) dnsswarm-asan dnsswarm-tsan test_dnsswarm test_dnsswarm-asan test_dq_plat test_dq_plat-asan $(DNSSWARM_OBJS) $(FUZZ_DNSSWARM_RESP_TARGET) $(FUZZ_DNSSWARM_MSG_TARGET) $(FUZZ_DNSSWARM_ARGS_TARGET)
	rm -f $(UT_ASAN_BINS)
	rm -f *.uta.o *.utn.o tests/*.uta.o tests/*.utn.o tools/*.uta.o tools/*.utn.o
	rm -f tests/fi/kari_fi_preload.so
	@# the header dependencies of the objects and programs (DEPFLAGS, CC_DEPS)
	rm -f *.d tools/*.d tools/*/*.d tests/*.d tests/db/*.d tests/fi/*.d tests/fuzz/*.d
	rm -f src/*/*.o src/*/*/*.o src/*/*.d src/*/*/*.d
	rm -f tools/*.o tools/*/*.o
	rm -f dbloader-drivers-*.stamp

# clean and the files ./configure wrote (docs/building.md)
distclean: clean
	rm -f config.mk config.log

run: $(TARGET)
	./$(TARGET)

# Fuzz sources are compiled once (fuzzer-no-link instrumentation) and the objects
# shared by every fuzzer; only the link step adds libFuzzer (-fsanitize=fuzzer).
# A report of UBSan ends the run (-fno-sanitize-recover): without it libFuzzer goes on, keeps no input and exits with 0.
FUZZ_OBJ_CFLAGS = -O1 -g -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined -fPIE -std=c11 -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED $(VERSION_DEF) $(SRC_INC_FLAGS)
.SUFFIXES: .fz.o .c
.c.fz.o:
	$(CC) $(FUZZ_OBJ_CFLAGS) $(DEPFLAGS) -c $< -o $@

fuzz: $(FUZZ_TARGET)
$(FUZZ_TARGET): $(FUZZ_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_core: $(FUZZ_CORE_TARGET)
$(FUZZ_CORE_TARGET): $(FUZZ_CORE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CORE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone: $(FUZZ_ZONE_TARGET)
$(FUZZ_ZONE_TARGET): $(FUZZ_ZONE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_image: $(FUZZ_ZONE_IMAGE_TARGET)
$(FUZZ_ZONE_IMAGE_TARGET): $(FUZZ_ZONE_IMAGE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_IMAGE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_image_validate: $(FUZZ_ZONE_IMAGE_VALIDATE_TARGET)
$(FUZZ_ZONE_IMAGE_VALIDATE_TARGET): $(FUZZ_ZONE_IMAGE_VALIDATE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_IMAGE_VALIDATE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_zone_krs: $(FUZZ_KRS_TARGET)
$(FUZZ_KRS_TARGET): $(FUZZ_KRS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_KRS_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_krd: $(FUZZ_KRD_TARGET)
$(FUZZ_KRD_TARGET): $(FUZZ_KRD_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_KRD_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_krm: $(FUZZ_KRM_TARGET)
$(FUZZ_KRM_TARGET): $(FUZZ_KRM_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_KRM_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_settings: $(FUZZ_ZONE_SETTINGS_TARGET)
$(FUZZ_ZONE_SETTINGS_TARGET): $(FUZZ_ZONE_SETTINGS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_SETTINGS_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_xfr_state: $(FUZZ_XFR_STATE_TARGET)
$(FUZZ_XFR_STATE_TARGET): $(FUZZ_XFR_STATE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_XFR_STATE_SRCS:.c=.fz.o) $(LDFLAGS)

# B3 phase 3: the framing of the worker -> router replies (src/server/core/dns_ipc_frame.h, header only): the router's parser and the worker's packer
fuzz_ipc_frame: $(FUZZ_IPC_FRAME_TARGET)
$(FUZZ_IPC_FRAME_TARGET): $(FUZZ_IPC_FRAME_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_IPC_FRAME_SRCS:.c=.fz.o) $(LDFLAGS)

# 0.8 A3: the link between the Backend and karidns-tls, each side against a peer that has been taken over
fuzz_ctrl_kcw_backend: $(FUZZ_CTRL_KCW_BACKEND_TARGET)
$(FUZZ_CTRL_KCW_BACKEND_TARGET): $(FUZZ_CTRL_KCW_BACKEND_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_KCW_BACKEND_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctrl_kcw_daemon: $(FUZZ_CTRL_KCW_DAEMON_TARGET)
$(FUZZ_CTRL_KCW_DAEMON_TARGET): $(FUZZ_CTRL_KCW_DAEMON_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_KCW_DAEMON_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctrl_kcr_backend: $(FUZZ_CTRL_KCR_BACKEND_TARGET)
$(FUZZ_CTRL_KCR_BACKEND_TARGET): $(FUZZ_CTRL_KCR_BACKEND_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_KCR_BACKEND_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_ctrl_kca_backend: $(FUZZ_CTRL_KCA_BACKEND_TARGET)
$(FUZZ_CTRL_KCA_BACKEND_TARGET): $(FUZZ_CTRL_KCA_BACKEND_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_KCA_BACKEND_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_ctrl_kcr_daemon: $(FUZZ_CTRL_KCR_DAEMON_TARGET)
$(FUZZ_CTRL_KCR_DAEMON_TARGET): $(FUZZ_CTRL_KCR_DAEMON_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_KCR_DAEMON_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lz

fuzz_ctrl_obj: $(FUZZ_CTRL_OBJ_TARGET)
$(FUZZ_CTRL_OBJ_TARGET): $(FUZZ_CTRL_OBJ_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_OBJ_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lz

fuzz_ctrl_sub: $(FUZZ_CTRL_SUB_TARGET)
$(FUZZ_CTRL_SUB_TARGET): $(FUZZ_CTRL_SUB_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_SUB_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lz

fuzz_tls_frames_backend: $(FUZZ_TLS_BACKEND_TARGET)
$(FUZZ_TLS_BACKEND_TARGET): $(FUZZ_TLS_BACKEND_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TLS_BACKEND_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_tls_frames_proxy: $(FUZZ_TLS_PROXY_TARGET)
$(FUZZ_TLS_PROXY_TARGET): $(FUZZ_TLS_PROXY_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TLS_PROXY_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_tls_peer_frames: $(FUZZ_TLS_PEER_TARGET)
$(FUZZ_TLS_PEER_TARGET): $(FUZZ_TLS_PEER_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TLS_PEER_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_json_escape: $(FUZZ_JSON_ESCAPE_TARGET)
$(FUZZ_JSON_ESCAPE_TARGET): $(FUZZ_JSON_ESCAPE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_JSON_ESCAPE_SRCS:.c=.fz.o) $(LDFLAGS)

# audit L19: the address text of the query path (ip_text() = inet_ntop(), ip_text_parse() = inet_pton()) and the ACL decisions on it
fuzz_ip_text: $(FUZZ_IP_TEXT_TARGET)
$(FUZZ_IP_TEXT_TARGET): $(FUZZ_IP_TEXT_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_IP_TEXT_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_deleg: $(FUZZ_DELEG_TARGET)
$(FUZZ_DELEG_TARGET): $(FUZZ_DELEG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DELEG_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_changes: $(FUZZ_ZONE_CHANGES_TARGET)
$(FUZZ_ZONE_CHANGES_TARGET): $(FUZZ_ZONE_CHANGES_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_CHANGES_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_dnssec_key_text: $(FUZZ_DNSSEC_KEY_TARGET)
$(FUZZ_DNSSEC_KEY_TARGET): $(FUZZ_DNSSEC_KEY_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSSEC_KEY_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctl_wire: $(FUZZ_CTL_WIRE_TARGET)
$(FUZZ_CTL_WIRE_TARGET): $(FUZZ_CTL_WIRE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTL_WIRE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctl_hs: $(FUZZ_CTL_HS_TARGET)
$(FUZZ_CTL_HS_TARGET): $(FUZZ_CTL_HS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTL_HS_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctl_data: $(FUZZ_CTL_DATA_TARGET)
$(FUZZ_CTL_DATA_TARGET): $(FUZZ_CTL_DATA_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTL_DATA_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_signzone: $(FUZZ_SIGNZONE_TARGET)
$(FUZZ_SIGNZONE_TARGET): $(FUZZ_SIGNZONE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_SIGNZONE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_key_file: $(FUZZ_KEY_FILE_TARGET)
$(FUZZ_KEY_FILE_TARGET): $(FUZZ_KEY_FILE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_KEY_FILE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_dnssec_verify: $(FUZZ_DNSSEC_VERIFY_TARGET)
$(FUZZ_DNSSEC_VERIFY_TARGET): $(FUZZ_DNSSEC_VERIFY_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSSEC_VERIFY_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_zone_text: $(FUZZ_ZONE_TEXT_TARGET)
$(FUZZ_ZONE_TEXT_TARGET): $(FUZZ_ZONE_TEXT_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ZONE_TEXT_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_conf: $(FUZZ_CONF_TARGET)
$(FUZZ_CONF_TARGET): $(FUZZ_CONF_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CONF_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_tsig: $(FUZZ_TSIG_TARGET)
$(FUZZ_TSIG_TARGET): $(FUZZ_TSIG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TSIG_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_dag: $(FUZZ_DAG_TARGET)
$(FUZZ_DAG_TARGET): $(FUZZ_DAG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_tsig_verify: $(FUZZ_TSIG_VERIFY_TARGET)
$(FUZZ_TSIG_VERIFY_TARGET): $(FUZZ_TSIG_VERIFY_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TSIG_VERIFY_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

# X-05: these harnesses had only coverage-build rules
fuzz_query_engine: $(FUZZ_QUERY_ENGINE_TARGET)
$(FUZZ_QUERY_ENGINE_TARGET): $(FUZZ_QUERY_ENGINE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_QUERY_ENGINE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_xfr_packet: $(FUZZ_XFR_PACKET_TARGET)
$(FUZZ_XFR_PACKET_TARGET): $(FUZZ_XFR_PACKET_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_XFR_PACKET_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_db_stream: $(FUZZ_DB_STREAM_TARGET)
$(FUZZ_DB_STREAM_TARGET): $(FUZZ_DB_STREAM_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DB_STREAM_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_db_image_frames: $(FUZZ_DB_IMAGE_FRAMES_TARGET)
$(FUZZ_DB_IMAGE_FRAMES_TARGET): $(FUZZ_DB_IMAGE_FRAMES_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DB_IMAGE_FRAMES_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_pdns_content: $(FUZZ_PDNS_CONTENT_TARGET)
$(FUZZ_PDNS_CONTENT_TARGET): $(FUZZ_PDNS_CONTENT_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_PDNS_CONTENT_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_nsec3_rebuild: $(FUZZ_NSEC3_REBUILD_TARGET)
$(FUZZ_NSEC3_REBUILD_TARGET): $(FUZZ_NSEC3_REBUILD_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_NSEC3_REBUILD_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_pdns_catalog: $(FUZZ_PDNS_CATALOG_TARGET)
$(FUZZ_PDNS_CATALOG_TARGET): $(FUZZ_PDNS_CATALOG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_PDNS_CATALOG_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_alias_response: $(FUZZ_ALIAS_RESPONSE_TARGET)
$(FUZZ_ALIAS_RESPONSE_TARGET): $(FUZZ_ALIAS_RESPONSE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_ALIAS_RESPONSE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_forward_response: $(FUZZ_FORWARD_RESPONSE_TARGET)
$(FUZZ_FORWARD_RESPONSE_TARGET): $(FUZZ_FORWARD_RESPONSE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_FORWARD_RESPONSE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_pdns_metadata: $(FUZZ_PDNS_METADATA_TARGET)
$(FUZZ_PDNS_METADATA_TARGET): $(FUZZ_PDNS_METADATA_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_PDNS_METADATA_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_db_logline: $(FUZZ_DB_LOGLINE_TARGET)
$(FUZZ_DB_LOGLINE_TARGET): $(FUZZ_DB_LOGLINE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DB_LOGLINE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_plugin_msg: $(FUZZ_PLUGIN_MSG_TARGET)
$(FUZZ_PLUGIN_MSG_TARGET): $(FUZZ_PLUGIN_MSG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_PLUGIN_MSG_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_db_checkline: $(FUZZ_DB_CHECKLINE_TARGET)
$(FUZZ_DB_CHECKLINE_TARGET): $(FUZZ_DB_CHECKLINE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DB_CHECKLINE_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto

fuzz_dynamic_update: $(FUZZ_DYNAMIC_UPDATE_TARGET)
$(FUZZ_DYNAMIC_UPDATE_TARGET): $(FUZZ_DYNAMIC_UPDATE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DYNAMIC_UPDATE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lpthread -lm

fuzz_dag_iter_classify: $(FUZZ_DAG_ITER_TARGET)
$(FUZZ_DAG_ITER_TARGET): $(FUZZ_DAG_ITER_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_ITER_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_hash: $(FUZZ_DAG_HASH_TARGET)
$(FUZZ_DAG_HASH_TARGET): $(FUZZ_DAG_HASH_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_HASH_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_chunked_http: $(FUZZ_DAG_CHUNKED_HTTP_TARGET)
$(FUZZ_DAG_CHUNKED_HTTP_TARGET): $(FUZZ_DAG_CHUNKED_HTTP_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_CHUNKED_HTTP_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_rdata_yaml: $(FUZZ_DAG_RDATA_YAML_TARGET)
$(FUZZ_DAG_RDATA_YAML_TARGET): $(FUZZ_DAG_RDATA_YAML_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_RDATA_YAML_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_axfr_stream: $(FUZZ_DAG_AXFR_STREAM_TARGET)
$(FUZZ_DAG_AXFR_STREAM_TARGET): $(FUZZ_DAG_AXFR_STREAM_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_AXFR_STREAM_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_cli_args: $(FUZZ_DAG_CLI_ARGS_TARGET)
$(FUZZ_DAG_CLI_ARGS_TARGET): $(FUZZ_DAG_CLI_ARGS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_CLI_ARGS_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_batch_file: $(FUZZ_DAG_BATCH_FILE_TARGET)
$(FUZZ_DAG_BATCH_FILE_TARGET): $(FUZZ_DAG_BATCH_FILE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_BATCH_FILE_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_replay_pcap_reader: $(FUZZ_DAG_REPLAY_PCAP_READER_TARGET)
$(FUZZ_DAG_REPLAY_PCAP_READER_TARGET): $(FUZZ_DAG_REPLAY_PCAP_READER_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_REPLAY_PCAP_READER_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_replay_diff: $(FUZZ_DAG_REPLAY_DIFF_TARGET)
$(FUZZ_DAG_REPLAY_DIFF_TARGET): $(FUZZ_DAG_REPLAY_DIFF_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_REPLAY_DIFF_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dag_tcp_reassembly: $(FUZZ_DAG_TCP_REASSEMBLY_TARGET)
$(FUZZ_DAG_TCP_REASSEMBLY_TARGET): $(FUZZ_DAG_TCP_REASSEMBLY_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DAG_TCP_REASSEMBLY_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

fuzz_dnsqps_resp: $(FUZZ_DNSQPS_RESP_TARGET)
$(FUZZ_DNSQPS_RESP_TARGET): $(FUZZ_DNSQPS_RESP_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSQPS_RESP_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_dnsqps_args: $(FUZZ_DNSQPS_ARGS_TARGET)
$(FUZZ_DNSQPS_ARGS_TARGET): $(FUZZ_DNSQPS_ARGS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSQPS_ARGS_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz

fuzz_dnsqps_tcp: $(FUZZ_DNSQPS_TCP_TARGET)
$(FUZZ_DNSQPS_TCP_TARGET): $(FUZZ_DNSQPS_TCP_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSQPS_TCP_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_dnsqps_msg: $(FUZZ_DNSQPS_MSG_TARGET)
$(FUZZ_DNSQPS_MSG_TARGET): $(FUZZ_DNSQPS_MSG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSQPS_MSG_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz

fuzz_dnsswarm_resp: $(FUZZ_DNSSWARM_RESP_TARGET)
$(FUZZ_DNSSWARM_RESP_TARGET): $(FUZZ_DNSSWARM_RESP_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSSWARM_RESP_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_dnsswarm_msg: $(FUZZ_DNSSWARM_MSG_TARGET)
$(FUZZ_DNSSWARM_MSG_TARGET): $(FUZZ_DNSSWARM_MSG_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSSWARM_MSG_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz

fuzz_dnsswarm_args: $(FUZZ_DNSSWARM_ARGS_TARGET)
$(FUZZ_DNSSWARM_ARGS_TARGET): $(FUZZ_DNSSWARM_ARGS_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_DNSSWARM_ARGS_SRCS:.c=.fz.o) $(LDFLAGS) -lssl -lcrypto -lz

fuzz_tapstat: $(FUZZ_TAPSTAT_TARGET)
$(FUZZ_TAPSTAT_TARGET): $(FUZZ_TAPSTAT_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_TAPSTAT_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_dag_all: fuzz_tapstat fuzz_dag fuzz_dag_hash fuzz_dag_iter_classify fuzz_dag_chunked_http fuzz_dag_rdata_yaml fuzz_dag_axfr_stream fuzz_dag_cli_args fuzz_dag_batch_file fuzz_dag_replay_pcap_reader fuzz_dag_replay_diff fuzz_dag_tcp_reassembly fuzz_dnsqps_resp fuzz_dnsqps_args fuzz_dnsqps_msg fuzz_dnsqps_tcp fuzz_dnsswarm_resp fuzz_dnsswarm_msg fuzz_dnsswarm_args

fuzz_dag_test: fuzz_dag_all
	@sh tests/run_fuzz_smoke_test.sh dag

fuzz_ctl_txrec: $(FUZZ_CTL_TXREC_TARGET)
$(FUZZ_CTL_TXREC_TARGET): $(FUZZ_CTL_TXREC_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTL_TXREC_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_ctrl_json: $(FUZZ_CTRL_JSON_TARGET)
$(FUZZ_CTRL_JSON_TARGET): $(FUZZ_CTRL_JSON_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_JSON_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_ctrl_state: $(FUZZ_CTRL_STATE_TARGET)
$(FUZZ_CTRL_STATE_TARGET): $(FUZZ_CTRL_STATE_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_STATE_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto

fuzz_ctrl_admin: $(FUZZ_CTRL_ADMIN_TARGET)
$(FUZZ_CTRL_ADMIN_TARGET): $(FUZZ_CTRL_ADMIN_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_CTRL_ADMIN_SRCS:.c=.fz.o) $(LDFLAGS) -lcrypto -lz

fuzz_karictl_report: $(FUZZ_KARICTL_REPORT_TARGET)
$(FUZZ_KARICTL_REPORT_TARGET): $(FUZZ_KARICTL_REPORT_SRCS:.c=.fz.o)
	$(CC) -O1 -g -fsanitize=fuzzer,address,undefined -fPIE -o $@ $(FUZZ_KARICTL_REPORT_SRCS:.c=.fz.o) $(LDFLAGS)

fuzz_karidns: fuzz fuzz_core fuzz_deleg fuzz_signzone fuzz_key_file fuzz_dnssec_verify fuzz_zone fuzz_zone_image fuzz_zone_image_validate fuzz_zone_krs fuzz_zone_krd fuzz_krm fuzz_zone_settings fuzz_conf fuzz_tsig fuzz_tsig_verify fuzz_query_engine fuzz_xfr_packet fuzz_dynamic_update fuzz_db_stream fuzz_db_image_frames fuzz_pdns_content fuzz_pdns_metadata fuzz_db_checkline fuzz_json_escape fuzz_zone_text fuzz_zone_changes fuzz_db_logline fuzz_plugin_msg fuzz_nsec3_rebuild fuzz_pdns_catalog fuzz_alias_response fuzz_forward_response fuzz_xfr_state fuzz_ipc_frame fuzz_tls_frames_backend fuzz_tls_frames_proxy fuzz_tls_peer_frames fuzz_ip_text fuzz_dnssec_key_text fuzz_ctl_wire fuzz_ctl_hs fuzz_ctl_data fuzz_karictl_report fuzz_ctl_txrec fuzz_ctrl_json fuzz_ctrl_state fuzz_ctrl_admin fuzz_ctrl_kcw_backend fuzz_ctrl_kcw_daemon fuzz_ctrl_kcr_backend fuzz_ctrl_kcr_daemon fuzz_ctrl_kca_backend fuzz_ctrl_obj fuzz_ctrl_sub

fuzz_karidns_test: fuzz_karidns
	@sh tests/run_fuzz_smoke_test.sh karidns

fuzz_all: fuzz_karidns fuzz_dag_all

# Every tests/fuzz/fuzz_*.c is in the list of tests/fuzz/targets.sh and every listed harness is built by fuzz_karidns or fuzz_dag_all.  The check is a shell function of
# targets.sh (tests/run_fuzz_smoke_test.sh and the nightly run call it first); this target runs it alone, the same with BSD make and GNU make.
.PHONY: fuzz_targets_check
fuzz_targets_check:
	@sh -c '. tests/fuzz/targets.sh && fuzz_targets_check && echo "fuzz_targets_check: every harness is listed and built"'

fuzz_test: fuzz_all
	@sh tests/run_fuzz_smoke_test.sh all

clean-fuzz:
	rm -f *.fz.o tests/fuzz/*.fz.o tools/*.fz.o tools/*/*.fz.o src/*/*.fz.o src/*/*/*.fz.o
	rm -f $(FUZZ_CTL_WIRE_TARGET) $(FUZZ_CTL_HS_TARGET) $(FUZZ_CTL_DATA_TARGET) $(FUZZ_CTRL_ADMIN_TARGET) $(FUZZ_CTRL_KCW_BACKEND_TARGET) $(FUZZ_CTRL_KCW_DAEMON_TARGET) $(FUZZ_CTRL_KCR_BACKEND_TARGET) $(FUZZ_CTRL_KCR_DAEMON_TARGET) $(FUZZ_CTRL_KCA_BACKEND_TARGET) $(FUZZ_CTRL_OBJ_TARGET) $(FUZZ_CTRL_SUB_TARGET) $(FUZZ_CTRL_STATE_TARGET) $(FUZZ_CTRL_JSON_TARGET) $(FUZZ_CTL_TXREC_TARGET)
	rm -f $(FUZZ_XFR_STATE_TARGET) $(FUZZ_KRS_TARGET) $(FUZZ_KRD_TARGET) $(FUZZ_KRM_TARGET) $(FUZZ_ZONE_SETTINGS_TARGET) $(FUZZ_IPC_FRAME_TARGET) $(FUZZ_TLS_BACKEND_TARGET) $(FUZZ_TLS_PROXY_TARGET) $(FUZZ_TLS_PEER_TARGET) $(FUZZ_IP_TEXT_TARGET) $(FUZZ_DELEG_TARGET) $(FUZZ_ALIAS_RESPONSE_TARGET) $(FUZZ_FORWARD_RESPONSE_TARGET) $(FUZZ_KARICTL_REPORT_TARGET)
	rm -f $(FUZZ_TARGET) $(FUZZ_DNSSEC_KEY_TARGET) $(FUZZ_SIGNZONE_TARGET) $(FUZZ_KEY_FILE_TARGET) $(FUZZ_DNSSEC_VERIFY_TARGET) $(FUZZ_CORE_TARGET) $(FUZZ_ZONE_TARGET) $(FUZZ_ZONE_IMAGE_TARGET) $(FUZZ_ZONE_IMAGE_VALIDATE_TARGET) tests/fuzz/generate_zone_image_corpus $(FUZZ_CONF_TARGET) $(FUZZ_JSON_ESCAPE_TARGET) $(FUZZ_ZONE_TEXT_TARGET) $(FUZZ_ZONE_CHANGES_TARGET) $(FUZZ_TSIG_TARGET) $(FUZZ_DAG_TARGET) $(FUZZ_TSIG_VERIFY_TARGET) $(FUZZ_DB_STREAM_TARGET) $(FUZZ_PDNS_CONTENT_TARGET) $(FUZZ_PDNS_METADATA_TARGET) $(FUZZ_DB_CHECKLINE_TARGET)
	rm -f $(FUZZ_DAG_HASH_TARGET) $(FUZZ_DAG_CHUNKED_HTTP_TARGET) $(FUZZ_DAG_RDATA_YAML_TARGET) $(FUZZ_DAG_AXFR_STREAM_TARGET) $(FUZZ_DAG_CLI_ARGS_TARGET) $(FUZZ_DAG_BATCH_FILE_TARGET)
	rm -f $(FUZZ_DAG_REPLAY_PCAP_READER_TARGET) $(FUZZ_DAG_REPLAY_DIFF_TARGET) $(FUZZ_DAG_TCP_REASSEMBLY_TARGET) $(FUZZ_DAG_ITER_TARGET) $(FUZZ_TAPSTAT_TARGET)
	rm -f $(FUZZ_QUERY_ENGINE_TARGET) $(FUZZ_XFR_PACKET_TARGET) $(FUZZ_DB_IMAGE_FRAMES_TARGET) $(FUZZ_NSEC3_REBUILD_TARGET) $(FUZZ_PDNS_CATALOG_TARGET) $(FUZZ_DB_LOGLINE_TARGET) $(FUZZ_PLUGIN_MSG_TARGET) $(FUZZ_DYNAMIC_UPDATE_TARGET)

ASAN_TARGET = karidns-asan
ASAN_CFLAGS = -O1 -Wall -Wextra -std=c11 -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -DSANITIZER_BUILD -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -fPIE $(VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(SRC_INC_FLAGS)
ASAN_OBJS = $(SRCS:.c=.asan.o)

asan: $(ASAN_TARGET)

$(ASAN_TARGET): $(ASAN_OBJS)
	$(CC) $(ASAN_CFLAGS) -o $@ $^ $(LDFLAGS) -lcrypto

.SUFFIXES: .asan.o .c
.c.asan.o:
	$(CC) $(ASAN_CFLAGS) $(DEPFLAGS) -c $< -o $@

TSAN_TARGET = karidns-tsan
TSAN_CFLAGS = -O1 -Wall -Wextra -std=c11 -D_GNU_SOURCE -DOPENSSL_SUPPRESS_DEPRECATED -DSANITIZER_BUILD -g -fsanitize=thread -fPIE $(VERSION_DEF) $(BREW_CFLAGS) $(DARWIN_CFLAGS) $(SRC_INC_FLAGS)
TSAN_LDFLAGS = -fsanitize=thread -pie
TSAN_OBJS = $(SRCS:.c=.tsan.o)

tsan: $(TSAN_TARGET)

$(TSAN_TARGET): $(TSAN_OBJS)
	$(CC) $(TSAN_CFLAGS) -o $@ $^ $(LDFLAGS) $(TSAN_LDFLAGS) -lcrypto

.SUFFIXES: .tsan.o .c
.c.tsan.o:
	$(CC) $(TSAN_CFLAGS) $(DEPFLAGS) -c $< -o $@

# D1a: karidns with the TEST-ONLY control command `evict <zone> [view]` (the state of an evicted DB zone: in the directory, no data in memory),
# on the ASan/UBSan flags.  For tests/run_db_park_test.sh; never installed, and the command does not exist in any other build (the
# instrumented karidns of `make coverage` has it too, so that the coverage of the park code counts that test; it is not shipped either).
EVICT_TARGET = karidns-evict
EVICT_CFLAGS = $(ASAN_CFLAGS) -DKARIDNS_TEST_EVICT
EVICT_OBJS = $(SRCS:.c=.ev.o)

evict: $(EVICT_TARGET)

$(EVICT_TARGET): $(EVICT_OBJS)
	$(CC) $(EVICT_CFLAGS) -o $@ $^ $(LDFLAGS) -lcrypto

.SUFFIXES: .ev.o .c
.c.ev.o:
	$(CC) $(EVICT_CFLAGS) $(DEPFLAGS) -c $< -o $@

# --- ASan版ツール群 ---
KARICHECK_ASAN_SRCS = tools/admin/karicheck.c $(CONF_ZFIRST_SRCS) $(CHECK_SRCS)
karicheck-asan: $(KARICHECK_ASAN_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(KARICHECK_ASAN_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto

DAG_ASAN_SRCS = tools/dag/dag.c $(DAG_MOD_SRCS) $(DNS_LIB_SRCS)
# (files, not .PHONY: a phony one was linked again by every test that names it, and two tests of one tree running at once raced on the file it
# writes.  The headers come from karidns-signzone-asan.d / -tsan.d, which tools/cc_deps.sh writes and DEP_FILES reads, VERSION as for the others)
karidns-signzone-asan: VERSION $(SIGNZONE_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(SIGNZONE_SRCS) -o $@ $(LDFLAGS) -lcrypto

karidns-signzone-tsan: VERSION $(SIGNZONE_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) $(SIGNZONE_SRCS) -o $@ $(TSAN_LDFLAGS) -lcrypto -lpthread

dag-asan: $(DAG_ASAN_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(DAG_ASAN_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto -lz $(IDN_LDFLAGS)

dnsqps-asan: $(DNSQPS_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(DQ_XDP_CFLAGS) $(DNSQPS_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto -lz $(DQ_XDP_LIBS)

dnsqps-tsan: $(DNSQPS_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) $(DQ_XDP_CFLAGS) $(DNSQPS_SRCS) -o $@ $(TSAN_LDFLAGS) -lssl -lcrypto -lz -lpthread -lm $(DQ_XDP_LIBS)

dnsswarm-asan: $(DNSSWARM_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(DNSSWARM_SRCS) -o $@ $(LDFLAGS) -lssl -lcrypto -lz

dnsswarm-tsan: $(DNSSWARM_SRCS)
	$(CC_DEPS) $(TSAN_CFLAGS) $(DNSSWARM_SRCS) -o $@ $(TSAN_LDFLAGS) -lssl -lcrypto -lz -lpthread -lm

KARICTL_ASAN_SRCS = $(KARICTL_SRCS)
karictl-asan: $(KARICTL_ASAN_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(KARICTL_ASAN_SRCS) -o $@ $(LDFLAGS) -lcrypto -fsanitize=address,undefined

TAPSTAT_ASAN_SRCS = $(TAPSTAT_SRCS)
karidns-tapstat-asan: $(TAPSTAT_ASAN_SRCS)
	$(CC_DEPS) $(ASAN_CFLAGS) $(TAPSTAT_ASAN_SRCS) -o $@ $(LDFLAGS) -lcrypto -fsanitize=address,undefined

.PHONY: tools-asan
tools-asan: karidns-tls-asan karicheck-asan karidns-signzone-asan dag-asan karictl-asan karidns-tapstat-asan dnsqps-asan dnsswarm-asan

# review Makefile [19]: targets that are no files (aliases, test runners, coverage steps)
.PHONY: acl_match_test repl_manifest_test mem_advice_test said_once_test asan_test axfr_ixfr_test bind_ecs_subnet_test catalog_zone_test cidr_test config_directives_test coverage coverage-build coverage-clean coverage-fuzz coverage-fuzz-build coverage-fuzz-run coverage-report coverage-run coverage-shard-merge coverage-merge-shards coverage-suite-check coverage-suite-check-shards print-cov-bin-objs coverage_sweep_dag_test coverage_sweep_net_test coverage_sweep_test coverage_sweep_tools_test dag_format_test dag_iter_test dag_reassembly_test dag_tools_test db_fetch_test db_registry_test db_stream_test db_supervisor_test plugin_msg_test dns_diag_test dnssec_proofs_test deleg_test dnstap_test dynamic_update_test edns_ecs_test epoch_rcu_test evict extended_axfr_test fi_dag_test fi_misc_test fi_parsers_test fi_snapshot_test fi_wire_test fi_xfr_test fuzz_all fuzz_conf fuzz_dag_all fuzz_dag_axfr_stream fuzz_dag_batch_file fuzz_dag_chunked_http fuzz_dag_cli_args fuzz_dag_hash fuzz_dag_iter_classify fuzz_dag_rdata_yaml fuzz_dag_replay_diff fuzz_dag_replay_pcap_reader fuzz_dag_tcp_reassembly fuzz_dag_test fuzz_karidns fuzz_karidns_test fuzz_test fuzz_zone hash_test include_test karicheck_matrix_test listen_on_test park_test park_worker_test pdns_reader_test presigned_test qe_protocol_test query_expanded_test rfc_vectors_test rrl_test server_core_test server_stmt_test sig0_sign_test dnssec_key_test zone_canon_test zone_krs_test zone_sign_test snapshot_rebuild_test repl_pub_test repl_sub_test snapshot_sandbox_test sweep-tests test test-all tinydns_location_test tinydns_paths_test tinydns_test tinydns_timestamp_test unit-test-bins unit-tests unit-tests-asan unit-tests-portable unit-tests-portable-asan vulnerability_test wire_helpers_test xfr_opts_test zone_dir_test zone_image_test zone_import_test zone_parser_paths_test zone_text_test tapstat_test ctl_wire_test ctl_crypto_test ctl_proto_test ctl_transport_test karictl_remote_test ctrl_sup_test ctrl_serve_test ctrl_repl_test ctrl_sub_test ctrl_kcw_test ctrl_enc_test ctrl_client_test ctrl_tx_test ctrl_json_test ctrl_state_test ctl_txrec_test ctl_kcw_test ctl_kcr_test ctl_kca_test ctrl_feed_test ctrl_ages_test ctrl_bulk_test karictl_report_test error_codes_test crash_record_test

# The header dependencies of the objects and programs (DEPFLAGS, CC_DEPS above).  Read last: the first rule of a .d file must not become the
# default target.  Only the .d files that exist (the first build has none and needs none).
DEP_FILES != ls *.d src/*/*.d src/*/*/*.d tools/*/*.d tests/*.d tests/db/*.d tests/fi/*.d tests/fuzz/*.d $(COV_FUZZ_DIR)/*.d 2>/dev/null || true
-include $(DEP_FILES)
