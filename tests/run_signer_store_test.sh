#!/bin/sh
# run_signer_store_test.sh - karidns-signer on SQLite3 with a server that has a zone store, as a production server has it (`database { store }`; tests/run_signer_test.sh has none).
#   S1  what the signer has signed is served with no other reload than its own: names that are added, changed and taken out;
#   S2  a change between the signature and the reload: served by the next run, and no warning of a failed reload;
#   S3  a reload that is refused is a warning, and is repeated without a new signature (the same serial);
#   S4  a signature made anew without a change is served before the old one expires (validity 60 s);
#   S5  the signer is killed between the import and its state, S6 between its state and the reload: the next start brings the change to the server.
# Before the fix the server held every version of the signer after the first one ("held for the signer": the state named the signature before), and served the signatures until they had expired.
# Needs root; SKIP as tests/run_signer_test.sh.  About 3 minutes.
SG_STORE=on
export SG_STORE
exec sh "$(dirname "$0")/run_signer_test.sh"
