#ifndef DNS_ZONE_SETTINGS_H
#define DNS_ZONE_SETTINGS_H

/* dns_zone_settings.h - the canonical text of the settings of a zone (docs/krs1-spec.md section 5): the settings part of its content id */

#include <stdbool.h>
#include <stddef.h>

#include "dns_cidr.h"

/* text: what zone_settings_render() writes (at most KARIDNS_SETTINGS_MAX octets).  0: every setting has its default, and the canonical text says
 * so, it is never empty; only a zone file by itself has no settings, and nobody calls this for one.  trusted: the ECS trusted
 * resolvers that the zone data brought (zone_image_ecs_trusted()), which then stand in the place of those of the text; ntrusted 0 = none.
 * The canonical text goes to out (cap octets with a NUL); returns its length.  (size_t)-1, and the reason in err: the text is not valid, or
 * the result does not fit cap or KARIDNS_SETTINGS_MAX.  Statements that are not a part of the content are left out, and
 * so is the mark KARIDNS_SETTINGS_WHOLE: the allow-transfer of a canonical text always has every condition of the server it came from.  Whoever puts such a
 * text into force has to say so to zone_config_with_received() (rx_allow_transfer). */
size_t zone_settings_canonical(const char *text, size_t len, const acl_entry_t *trusted, int ntrusted, char *out, size_t cap, char *err, size_t errlen);

/* is text (from another server) in the canonical form?  Only then may it be put into force. */
bool zone_settings_is_canonical(const char *text, size_t len);

#endif
