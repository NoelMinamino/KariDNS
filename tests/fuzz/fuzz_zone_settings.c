/*
 * fuzz_zone_settings.c - the settings text of another server (dns_zone_settings.c, docs/krs1-spec.md section 5).
 *
 * A text that is accepted has one canonical form: made canonical again it stays as it is, and it is recognised as canonical.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "dns_config_parser.h"
#include "dns_diag.h"
#include "dns_zone_settings.h"

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) { (void)path; (void)flags; (void)mode; (void)writable; return -1; }

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    dns_diag_set_silent(true);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char a[KARIDNS_SETTINGS_MAX + 1], b[KARIDNS_SETTINGS_MAX + 1];
    char err[200] = "";
    char *text = malloc(size ? size : 1);
    if (!text) abort();
    memcpy(text, data, size);
    const size_t n = zone_settings_canonical(text, size, NULL, 0, a, sizeof(a), err, sizeof(err));
    if (n == (size_t)-1) {
        if (!err[0] || zone_settings_is_canonical(text, size)) abort();
    } else {
        if (n != strlen(a) || zone_settings_canonical(a, n, NULL, 0, b, sizeof(b), err, sizeof(err)) != n || strcmp(a, b) != 0 || !zone_settings_is_canonical(a, n)) abort();
        if (zone_settings_is_canonical(text, size) != (n == size && memcmp(a, text, n) == 0)) abort();
    }
    free(text);
    return 0;
}
