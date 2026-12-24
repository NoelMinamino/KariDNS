#ifndef DNS_UTC_TEXT_H
#define DNS_UTC_TEXT_H

/*
 * dns_utc_text.h - a unix time as "YYYY-MM-DD HH:MM:SS UTC", "never" for 0 and before (`karictl dbstatus`, `store`).
 *
 * Without the C library's time functions: gmtime_r() and localtime_r() load a time zone file on their first use, which the capability mode of
 * the Backend refuses (the process is killed by the trap).  Civil date from days: Howard Hinnant's algorithm.
 */

#include <stdint.h>
#include <stdio.h>

static inline void dns_utc_text(int64_t t, char *buf, size_t n) {
  if (t <= 0) {
    snprintf(buf, n, "never");
    return;
  }
  const int64_t rem = t % 86400, z = t / 86400 + 719468, era = z / 146097, doe = z - era * 146097;
  const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
  const int64_t d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9, y = yoe + era * 400 + (m <= 2);
  snprintf(buf, n, "%04lld-%02lld-%02lld %02lld:%02lld:%02lld UTC", (long long)y, (long long)m, (long long)d, (long long)(rem / 3600), (long long)(rem % 3600 / 60),
           (long long)(rem % 60));
}

#endif
