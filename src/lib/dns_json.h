#ifndef DNS_JSON_H
#define DNS_JSON_H

/*
 * dns_json.h - a text as a JSON string (RFC 8259 section 7), for every program of KariDNS that writes JSON.  No state, no allocation, no I/O but
 * the FILE given.
 *
 * '"' and '\' are escaped, every byte below 0x20 and 0x7F is written as \u00XX, a valid UTF-8 sequence (RFC 3629: shortest form, no surrogate,
 * nothing above U+10FFFF) stays as it is.  A byte that is part of none (a zone file, a file name, a command line can hold any) would make the
 * document invalid (RFC 8259 section 8.1): U+FFFD REPLACEMENT CHARACTER is written for it.
 */

#include <stddef.h>
#include <stdio.h>

/* The length of the valid UTF-8 sequence (as above) that in[0..n) starts with, 0 when it starts with none: for other texts that must be UTF-8 (Prometheus labels) */
size_t dns_json_utf8_len(const char *in, size_t n);

/* The content of the string (no quotes) for in[0..n).  The result goes to out like snprintf(): at most cap - 1 bytes and a
 * NUL; returns the length the full result has (at most 6 * n). */
size_t dns_json_escape(char *out, size_t cap, const char *in, size_t n);

/* The string with its quotes, or null for NULL */
void dns_json_fput(FILE *fp, const char *s);
/* The same with \u00XX, the value of the octet, in place of U+FFFD: the reader can tell which octet it was (dag --replay) */
void dns_json_fput_octets(FILE *fp, const char *s);

#endif /* DNS_JSON_H */
