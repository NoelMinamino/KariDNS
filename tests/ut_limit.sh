#!/bin/sh
# ut_limit.sh - the watchdog limit in seconds of one ASan unit test binary
#
#   sh tests/ut_limit.sh test_store          (test_store-asan is the same)
#
# UT_TIMEOUT (default 300 s) for every test; the store tests run every phase of the store in one binary (proto phases, kill
# loops, 60 evict / attach cycles) and need more under ASan on a slow CI VM (test_db_store took 309 s there), so they get
# UT_TIMEOUT_LONG (default 900 s), and so do test_ctrl_sub (two minutes of one CPU, and on a host with other work as much again and more) and
# test_response_cache (184 s alone on a host of 8 CPUs; with other work there it was still calculating after 300 s).  The one list for
# tests/run_all_suite.sh --asan and make unit-tests-asan, which both hand the number to tests/run_unit_with_watchdog.sh.
case "${1%-asan}" in
    test_db_store|test_store|test_xfr_store|test_ctrl_sub|test_response_cache) echo "${UT_TIMEOUT_LONG:-900}" ;;
    *) echo "${UT_TIMEOUT:-300}" ;;
esac
