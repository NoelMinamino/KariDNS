# tests/fuzz/targets.sh - the one list of the libFuzzer harnesses (sourced by sh scripts; no shebang, not run on its own).
#
# Sourced by tests/run_fuzz_smoke_test.sh, tests/run_sanitizer_smoke_test.sh and tests/run_fuzz_nightly.sh
# (.github/workflows/fuzzing.yml).  A harness tests/fuzz/fuzz_<name>.c that is in neither list fails
# fuzz_targets_check, so a new harness cannot be left out of the nightly run again (in the nightly run of
# 2026-11, 17 of 41 harnesses never started and 3 were in no smoke list).
#
# The binary is tests/fuzz/<name>; "make fuzz_karidns" builds the first list, "make fuzz_dag_all" the second.

FUZZ_KARIDNS_TARGETS="fuzz_dns_wire fuzz_dns_server_core fuzz_zone_parser fuzz_zone_image fuzz_zone_image_validate fuzz_zone_krs fuzz_zone_krd fuzz_krm fuzz_zone_settings
fuzz_conf_parser fuzz_tsig_sign fuzz_tsig_verify fuzz_query_engine fuzz_xfr_packet fuzz_dynamic_update
fuzz_db_stream fuzz_db_image_frames fuzz_pdns_content fuzz_pdns_metadata fuzz_db_checkline fuzz_json_escape
fuzz_zone_text fuzz_zone_changes fuzz_db_logline fuzz_plugin_msg fuzz_nsec3_rebuild fuzz_pdns_catalog fuzz_alias_response
fuzz_forward_response fuzz_xfr_state fuzz_ipc_frame fuzz_tls_frames_backend fuzz_tls_frames_proxy fuzz_tls_peer_frames fuzz_ip_text fuzz_deleg fuzz_dnssec_key_text fuzz_signzone fuzz_key_file fuzz_dnssec_verify
fuzz_karictl_report fuzz_ctl_wire fuzz_ctl_hs fuzz_ctl_data fuzz_ctl_txrec fuzz_ctrl_json fuzz_ctrl_state fuzz_ctrl_admin fuzz_ctrl_kcw_backend fuzz_ctrl_kcw_daemon fuzz_ctrl_kcr_backend fuzz_ctrl_kcr_daemon fuzz_ctrl_kca_backend fuzz_ctrl_obj fuzz_ctrl_sub"

FUZZ_DAG_TARGETS="fuzz_dag_response fuzz_dag_hash fuzz_dag_iter_classify fuzz_dag_chunked_http
fuzz_dag_rdata_yaml fuzz_dag_axfr_stream fuzz_dag_cli_args fuzz_dag_batch_file
fuzz_dag_replay_pcap_reader fuzz_dag_replay_diff fuzz_dag_tcp_reassembly fuzz_tapstat
fuzz_dnsqps_resp fuzz_dnsqps_args fuzz_dnsqps_msg fuzz_dnsqps_tcp fuzz_dnsswarm_resp
fuzz_dnsswarm_msg fuzz_dnsswarm_args"

FUZZ_ALL_TARGETS="$FUZZ_KARIDNS_TARGETS $FUZZ_DAG_TARGETS"

# The make target that builds tests/fuzz/<binary> (the Makefile; most are the binary's name)
fuzz_make_target_of() {
    case "$1" in
        fuzz_dns_wire)         echo fuzz ;;
        fuzz_dns_server_core)  echo fuzz_core ;;
        fuzz_zone_parser)      echo fuzz_zone ;;
        fuzz_conf_parser)      echo fuzz_conf ;;
        fuzz_tsig_sign)        echo fuzz_tsig ;;
        fuzz_dag_response)     echo fuzz_dag ;;
        *)                     echo "$1" ;;
    esac
}

# Every tests/fuzz/fuzz_*.c is in a list, every listed name has its source, and the Makefile's aggregate target of its list
# (fuzz_karidns, fuzz_dag_all) builds it: the nightly run builds "make fuzz_all", and a harness left out of it failed there as
# "not built" (fuzz_dnsqps_tcp, 2026-12-03 and 12-05).  Run from the top of the tree.  Prints each mismatch; returns 1 if there is one.
fuzz_targets_check() {
    _ftc_rc=0
    for _ftc_src in tests/fuzz/fuzz_*.c; do
        _ftc_t=${_ftc_src#tests/fuzz/}
        _ftc_t=${_ftc_t%.c}
        case " $(echo $FUZZ_ALL_TARGETS) " in
            *" $_ftc_t "*) ;;
            *) echo "fuzz target $_ftc_t ($_ftc_src) is not in tests/fuzz/targets.sh"; _ftc_rc=1 ;;
        esac
    done
    for _ftc_t in $FUZZ_ALL_TARGETS; do
        [ -f "tests/fuzz/$_ftc_t.c" ] || { echo "tests/fuzz/targets.sh lists $_ftc_t, but tests/fuzz/$_ftc_t.c does not exist"; _ftc_rc=1; }
    done
    for _ftc_agg in fuzz_karidns fuzz_dag_all; do
        if [ "$_ftc_agg" = fuzz_karidns ]; then _ftc_list=$FUZZ_KARIDNS_TARGETS; else _ftc_list=$FUZZ_DAG_TARGETS; fi
        _ftc_deps=" $(sed -n "s/^$_ftc_agg:\(.*\)/\1/p" Makefile | tr -d '\r') "
        for _ftc_t in $_ftc_list; do
            _ftc_m=$(fuzz_make_target_of "$_ftc_t")
            case "$_ftc_deps" in
                *" $_ftc_m "*) ;;
                *) echo "fuzz target $_ftc_t is listed in tests/fuzz/targets.sh, but \"make $_ftc_agg\" does not build it (add $_ftc_m to $_ftc_agg in the Makefile)"; _ftc_rc=1 ;;
            esac
        done
    done
    return $_ftc_rc
}
