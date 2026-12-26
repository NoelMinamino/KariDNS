#ifndef DAG_PLUS_OPTS_H
#define DAG_PLUS_OPTS_H

#include <stddef.h>

/* dig-compatible "+keyword" spelling of the query options (BIND 9.20 dig.c plus_option()): the abbreviations (+shor = +short,
 * +ti=5 = +timeout=5, +co = +coflag), the aliases (+do = +dnssec, +http = +https, +retries = +retry), the case rules (a leading
 * "no" in any case, then the first letters of the keyword in lower case) and the "=value" given to an option without a value
 * (+short=1 is +short).  dag's parser only knows the full spelling, so the command line, a batch line and the --replay options
 * are passed through this layer first. */

/* The canonical spelling of one argument.  Returns 0 when the argument stays as it is: not a "+" option, invalid (a prefix that
 * is too short, a value missing or given where dig refuses it, "+no" of an option without a negative form), or an option only
 * dag has (+glue, +hexdump, +udp, +trace2, +tsig=, ... : exact spelling, as the parser reads it).  Otherwise returns the size
 * (with the NUL) of the canonical argument and, when cap is large enough, writes it to out. */
size_t dag_plus_canon(const char *arg, char *out, size_t cap);

/* Rewrites argv[1..argc-1] in place with the canonical spelling.  consume(argc, argv, i) gives the number of arguments the
 * argument i takes (the option and its value, like -q +name), so a value that looks like "+x" is left alone; NULL means one.
 * Returns the block that holds the new strings (NULL when nothing changed): the caller frees it after the last use of argv;
 * entries of argv that were rewritten point into that block and must not be read after free(). */
/* The values dig reads as numbers (dig.c parse_uint(): the whole string, at most a limit), checked before any query as dig
 * does: 0, or dig's exit status after printing its messages (10 for a +option, 1 for a port, an IXFR serial or an EDNS
 * option).  consume() tells how many arguments argv[i] takes. */
int dag_check_values(int argc, char **argv, int (*consume)(int argc, char **argv, int i));

/* The EDNS option code of "+ednsopt=CODE[:hex]": a number or one of dig's names (NSID, COOKIE, ...); -1 if neither. */
int dag_edns_code(const char *code, size_t len);

char *dag_canon_plus_argv(int argc, char **argv, int (*consume)(int argc, char **argv, int i));

#endif /* DAG_PLUS_OPTS_H */
