/*
 * karictl_report.h - what karictl support-report writes: the anonymizer, the secret redactor and the report file (0.8 B4).
 *
 * Portable (no FreeBSD call, no server or configuration header: karictl may use src/lib only), so that the unit test
 * (tests/test_karictl_report.c) runs on every platform.  Two rules:
 *   - a secret is redacted always, also with --names (names = true);
 *   - without --names every name, address and path is replaced by a pseudonym, the same one everywhere in the report.  In a configuration the
 *     rule is default-deny: a word that is not in the vocabulary of KariDNS and not a number gets a pseudonym.
 */
#ifndef KARICTL_REPORT_H
#define KARICTL_REPORT_H

#include <stdbool.h>
#include <stddef.h>

typedef struct { char *p; size_t len, cap; bool oom; } kr_buf_t;      /* a growing text, NUL-terminated once something was put */
void kr_put(kr_buf_t *b, const char *s, size_t n);
void kr_puts(kr_buf_t *b, const char *s);
void kr_buf_free(kr_buf_t *b);                                       /* wipes the text, then frees it */

typedef struct kr_anon kr_anon_t;
kr_anon_t *kr_anon_new(bool names);
void kr_anon_free(kr_anon_t *a);
bool kr_anon_failed(const kr_anon_t *a);                             /* out of memory somewhere: do not write the report */

/* Learn the names and the secrets of a configuration (nothing is written), and the host's name, before any other text is written. */
void kr_learn_config(kr_anon_t *a, const char *text, size_t len);
void kr_learn_host(kr_anon_t *a, const char *name);

/* A configuration in the syntax of karidns.conf: comments dropped, secrets redacted, names replaced. */
void kr_config(kr_anon_t *a, const char *text, size_t len, kr_buf_t *out);
/* A text of karictl (replies of the server, error messages): the same treatment for free text. */
void kr_text(kr_anon_t *a, const char *text, size_t len, kr_buf_t *out);
/* One file path. */
void kr_path(kr_anon_t *a, const char *path, kr_buf_t *out);

/* Could the report file be created?  false with the reason in err: to tell it before the report is collected.  Creates nothing. */
bool kr_check_output(const char *path, char *err, size_t errlen);
/* Create the report file: a new file of mode 0600.  Anything that exists under the name (a file, a symbolic link, also a dangling one) is
 * refused.  Returns the descriptor or -1 with the reason in err. */
int kr_open_output(const char *path, char *err, size_t errlen);

bool kr_vocab_has(kr_anon_t *a, const char *word);                   /* for the test that compares the vocabulary with the parser */

#endif
