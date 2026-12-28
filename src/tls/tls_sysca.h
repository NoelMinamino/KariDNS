#ifndef TLS_SYSCA_H
#define TLS_SYSCA_H

/*
 * tls_sysca.h - the CAs of the system from their directory, for a `tls` statement with a remote-hostname and no ca-file on a system without the bundle (TLS_SYSTEM_CA): FreeBSD 14 has only the hashed
 * directory of certctl(8), which is one of the two places where OpenSSL, and so BIND, looks by default (X509_LOOKUP_hash_dir(3)).  karidns-tls opens no files: it gets the text of all of them as it gets that of the
 * bundle.  For the manager of karidns and for karicheck.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TLS_SYSCA_FILES 1000                /* (some 150 are usual) */
#define TLS_SYSCA_FILE_MAX 65536            /* octets of one, the text before the certificate included */
#define TLS_SYSCA_MAX (1024 * 1024 - 1)     /* octets of all certificates: what karidns-tls reads of one file (PEM_MAX of tls_proxy.c) */

/* The name of a certificate in such a directory: HHHHHHHH.N (those of revocation lists have an r before the N) */
static inline bool tls_sysca_name(const char *s) {
  return strspn(s, "0123456789abcdef") == 8 && s[8] == '.' && s[9] && strspn(s + 9, "0123456789") == strlen(s + 9);
}

/* The certificates of dir, one PEM block behind the other, in memory of malloc().  A file that cannot be read, or has none, is left out, as OpenSSL does.  NULL: *why, a constant or of strerror() */
static inline char *tls_sysca_read(const char *dir, size_t *len, const char **why) {
  static const char head[] = "-----BEGIN CERTIFICATE-----", tail[] = "-----END CERTIFICATE-----";
  DIR *const d = opendir(dir);
  char *const all = d ? malloc(TLS_SYSCA_MAX + 1) : NULL, *const one = d ? malloc(TLS_SYSCA_FILE_MAX + 1) : NULL;
  int files = 0;
  *len = 0;
  *why = !d ? strerror(errno) : !all || !one ? "out of memory" : NULL;
  for (struct dirent *e; !*why && (e = readdir(d)) != NULL;) {
    if (!tls_sysca_name(e->d_name)) continue;
    if (++files > TLS_SYSCA_FILES) {
      *why = "there are more than 1000 files in it";
      break;
    }
    struct stat st;
    size_t n = 0;
    const int fd = openat(dirfd(d), e->d_name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= TLS_SYSCA_FILE_MAX)
      for (ssize_t r; n < TLS_SYSCA_FILE_MAX && (r = read(fd, one + n, TLS_SYSCA_FILE_MAX - n)) > 0;) n += (size_t)r;
    if (fd >= 0) close(fd);
    one[n] = '\0';
    const char *const from = strstr(one, head), *const to = from ? strstr(from, tail) : NULL;
    if (!to) continue;
    n = (size_t)(to - from) + sizeof(tail) - 1;
    if (*len + n + 1 > TLS_SYSCA_MAX) {
      *why = "its certificates are more than 1 MB";
      break;
    }
    memcpy(all + *len, from, n);
    all[*len + n] = '\n';
    *len += n + 1;
  }
  if (!*why && *len == 0) *why = "there is no certificate in it";
  if (d) closedir(d);
  free(one);
  if (!*why) {
    all[*len] = '\0';
    return all;
  }
  free(all);
  return NULL;
}

#endif /* TLS_SYSCA_H */
