#!/bin/sh
# run_webadmin_fleet_gui_test.sh - the page of the WebAdmin without a database (mode = stateless) in a real browser, with the real karidns-ctrl and two real servers: Firefox
# (headless, a fresh profile that talks to nothing outside this machine) through geckodriver signs in with the operator file, enrolls the servers with the codes that karictl prints on
# its terminal, shows their state, and runs an action; the list is read again from IndexedDB, a server gets a new key while a form is filled in, and the list goes to a second browser
# session as a file.  webadmin/test/e2e/gui_fleet.mjs has the scenarios; tests/run_webadmin_fleet_test.sh makes everything they need, and does the rest of the stateless mode without a
# browser.
# Environment: FIREFOX and GECKODRIVER (default: from PATH), GUI_MAX_RSS_MIB (the resident size, in MiB, at which the browser is killed; default 4096), KEEP=1 to keep the work
# directory.  SKIP (exit 0, with the reason) without Firefox, geckodriver, fonts, node 22.13, FreeBSD, root, or an OpenSSL with ML-KEM.  About 2 minutes.
KARI_FLEET_GUI=1; export KARI_FLEET_GUI
exec sh "$(cd "$(dirname "$0")" && pwd)/run_webadmin_fleet_test.sh"
