#!/bin/sh
# run_ctl_crypto_lint_test.sh - static rules and test vectors of the control channel (docs/kdctl1-spec.md 6.7, 18.2 and appendix A).
#   1. tests/check_ctl_crypto_lint.pl passes on this tree and fails on a scratch tree for each forbidden thing, but not for a comment about it;
#   2. tests/ctl_vectors_check.pl computes tests/vectors/kdctl1.txt and kdctl1_objects.txt again with its own HKDF, AES-GCM and P-384, and refuses a changed file.  Public
#      keys, K_pq and signatures come from the openssl command: without ML-KEM / ML-DSA (before OpenSSL 3.5) that part is left out;
#      KARIDNS_REQUIRE_MLDSA=1 makes this a failure.
# Needs sh, perl and the openssl command.  Run from anywhere.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT" || exit 1
FAIL=0
ok()  { echo "  [OK] $1"; }
bad() { echo "  [FAIL] $1"; FAIL=1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/ctl_lint.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
LINT="perl $ROOT/tests/check_ctl_crypto_lint.pl"

OUT=$($LINT 2>&1) && ok "this tree: $OUT" || bad "this tree: $OUT"

mk() { rm -rf "$T/t"; mkdir -p "$T/t/src/ctl" "$T/t/src/ctrld" "$T/t/tools/admin" "$T/t/src/server/core"; echo 'int x;' > "$T/t/src/ctl/ctl_a.c"; }
refused() {  # refused FILE 'CODE'
    mk; printf '%s\n' "int y;" "$2" >> "$T/t/$1"
    OUT=$($LINT --root "$T/t" 2>&1); RC=$?
    if [ $RC -eq 1 ] && printf '%s\n' "$OUT" | grep -q "$1:[23]: "; then ok "$1: $2 is refused"; else bad "$1: $2 is not refused (rc=$RC): $OUT"; fi
}
allowed() {
    mk; printf '%s\n' "$2" >> "$T/t/$1"
    OUT=$($LINT --root "$T/t" 2>&1) && ok "$1: $2 is allowed" || bad "$1: $2 is refused: $OUT"
}
A=src/ctl/ctl_a.c
refused $A 'EVP_PKEY_derive_set_peer_ex(ctx, peer, 0);'
refused $A 'EVP_PKEY_derive_set_peer_ex(ctx, peer, 1);'
refused tools/admin/karidns_ctrl.c 'EVP_PKEY_derive_set_peer_ex(ctx, peer, 0);'
for p in ikme deterministic test-entropy mu message-encoding; do refused $A "f(\"$p\");"; done
for m in OSSL_KEM_PARAM_IKME OSSL_SIGNATURE_PARAM_DETERMINISTIC OSSL_SIGNATURE_PARAM_TEST_ENTROPY OSSL_SIGNATURE_PARAM_MU OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING; do
    refused $A "f($m);"
done
refused src/ctl/ctl_selftest.c 'f("mu");'
refused src/ctrld/ctrl_a.c 'f("ikme");'
refused src/ctrld/ctrl_a.c 'x = rand();'
refused src/ctl/ctl_selftest.c 'f(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING);'
refused $A 'x = rand();'
refused $A 'x = arc4random_uniform(5);'
refused $A 'if (memcmp(a, frag->tag, 16) == 0) x = 1;'
refused $A 'f("--no-approve");'
refused tools/admin/karictl.c 'f("--auto-approve");'
allowed $A '/* never "ikme", "mu" or EVP_PKEY_derive_set_peer_ex() */'
allowed $A 'f("/*"); // "deterministic" is not used'
allowed $A 'EVP_PKEY_derive_set_peer(ctx, peer); if (CRYPTO_memcmp(a, tag, 16) == 0) x = 1;'
allowed src/ctl/ctl_selftest.c 'f("ikme"); f("deterministic");'

CHECK="perl $ROOT/tests/ctl_vectors_check.pl"
OUT=$($CHECK 2>&1) && ok "the vectors: $(printf '%s\n' "$OUT" | tail -1)" || bad "the vectors: $OUT"
printf '%s\n' "$OUT" | grep SKIP

[ $FAIL -eq 0 ] && echo "run_ctl_crypto_lint_test: PASS" || echo "run_ctl_crypto_lint_test: FAIL"
exit $FAIL
