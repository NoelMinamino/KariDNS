#ifndef DNS_ZONE_KRS_BUILD_H
#define DNS_ZONE_KRS_BUILD_H

/*
 * dns_zone_krs_build.h - a zone image from a KRS1 stream of another server (docs/krs1-spec.md), the other way round than dns_zone_krs_image.c.
 *
 * The stream comes in pieces of any size and is hostile.  The limits hold while it comes, and memory is taken for what has come, never for what it says.  The image that comes out has the
 * content id of the stream: that is computed from the image again, so nothing that this server cannot serve as it was sent is ever taken for the real thing.
 */

#include "dns_zone_krs.h"

typedef struct krs_build_s krs_build_t;

/* apex: the zone that the stream has to be of (absolute text).  max_records, max_bytes (octets of the stream): 0 = no limit.  NULL: out of memory */
krs_build_t *krs_build_new(const char *apex, uint64_t max_records, uint64_t max_bytes);
void krs_build_free(krs_build_t *b);

/* The next octets.  KRS_OK, or the error that all later calls give too: KRS_E_INTERNAL is no memory (the zone can be tried again), KRS_E_LIMIT a limit, everything else a fault of the stream */
krs_rc_t krs_build_add(krs_build_t *b, const uint8_t *data, size_t len);

/* The end of the stream.  KRS_OK: *img is the caller's (zone_image_free()), id the content id.  KRS_E_MISMATCH: this server would serve another content than the one that was sent.
 * KRS_E_LIMIT: a rule that this server has for every zone refuses it (validate_zone_pdns_types(), validate_zone_cname(), validate_zone_rdata()) */
krs_rc_t krs_build_finish(krs_build_t *b, uint8_t id[KRS_ID_LEN], zone_image_t **img);

/* After KRS_OK of krs_build_finish(): the canonical text of the settings, as long as b is there; every stream that was taken has them */
const char *krs_build_settings(const krs_build_t *b, size_t *len);
const char *krs_build_why(const krs_build_t *b);

#endif
