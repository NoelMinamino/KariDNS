#ifndef DNS_ZONE_CUT_H
#define DNS_ZONE_CUT_H

/*
 * What is a zone cut, and what does it hide (RFC 1034 section 4.3.2, draft-ietf-dnsop-delext-14, draft-ietf-deleg-13 section 5.2).
 *
 * The one place of these rules: the query engine (referrals, proofs, signatures of additional records, EDE 34), the zone image, the zone lint, the signer, the verifier and the two that make or
 * read presigned PowerDNS rows keep the names of a zone in structures of their own and ask here.  Of several cuts on the way down to a name the one nearest to the apex counts.
 *
 *   records at the name   DE=0 (every client of today)                    DE=1
 *   NS                    referral with NS                                the same
 *   NS and DELEG          referral with NS                                referral with DELEG, no NS
 *   DELEG alone           no referral: the name exists, those below       referral with DELEG
 *                         it do not (deleg-13 section 5.2.2.1)
 *
 * "DELEG" stands for every NS-Omitting Delegation Type (dns_deleg.h).
 */

#include <stdbool.h>
#include <stdint.h>
#include "dns_deleg.h"

/* An RR of this type makes a cut of its owner, a name below the apex.  At a wildcard only NS does, as before: a Delegation Type must not be there (delext-14 section 4.4), and is data like any
 * other when it is */
static inline bool zone_cut_makes(uint16_t type, bool wildcard) { return type == 2 || (!wildcard && dns_type_ns_omitting(type)); }

/* At a cut the zone has these RRsets, and no others: what the parent says about the child (RFC 4035 section 2.3, delext-14 section 2.2) and their DNSSEC records.  Address records there are glue */
static inline bool zone_cut_holds(uint16_t type) { return type == 2 || type == 43 || type == 46 || type == 47 || dns_type_is_delegation(type); }

/* Of these the parent signs all but NS (RFC 4035 section 2.2, delext-14 section 6); a cut with one of them has its NSEC3 in an opt-out chain too (RFC 5155 section 7.1, delext-14 section 6.4) */
static inline bool zone_cut_signs(uint16_t type) { return type == 43 || dns_type_is_delegation(type); }

/* Does the cut give the client a referral?  (If not, it is one of an NS-Omitting type alone and the client does not know them: the answer is a negative one from this zone.) */
static inline bool zone_cut_refers(bool has_ns, bool de) { return has_ns || de; }

#endif
