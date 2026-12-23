/* the parser of a DNS answer from the network (untrusted input), shared by the client tools */
#ifndef DQ_RESP_H
#define DQ_RESP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint16_t id, rcode;          /* rcode with the extended bits of an OPT record */
    uint16_t qd, an, ns, ar;
    bool tc, aa, opt;
} dq_resp_t;
/* -1 = not an answer (shorter than a header, QR clear), 1 = an answer whose records are cut or malformed (the header fields are set), 0 = ok */
int dq_resp_parse(const uint8_t *p, size_t n, dq_resp_t *r);
/* the offset after the name at off, 0 when it runs past the end or uses a reserved label type; a compression pointer ends the name and is not followed */
size_t dq_skip_name(const uint8_t *p, size_t n, size_t off);

#endif
