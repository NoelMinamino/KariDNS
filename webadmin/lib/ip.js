// The text of an IP address in one form (H7-A4, R3): the list `trusted-proxy` is compared with the address of the peer and with the entries of X-Forwarded-For as text, so
// 2001:DB8::1, 2001:db8:0:0:0:0:0:1 and ::ffff:192.0.2.1 (for 192.0.2.1) must all come out as one string, or a proxy written in one form is no proxy for a peer that the
// kernel shows in another, and every client of that proxy shares the proxy's address (and its rate limits and locks).

import net from 'node:net';

// -> the canonical text (IPv4: dotted decimal, an IPv4-mapped IPv6 address is the IPv4 one; IPv6: the compressed lower case form of RFC 5952, no zone), or null when the text is
// no IP address.  `local` (the peer of a UNIX socket) is not an address; callers keep it apart.
export function canonicalIp(text) {
  const a = String(text ?? '').trim();
  if (net.isIPv4(a)) return a;
  if (!net.isIPv6(a) || a.includes('%')) return null;
  // (the URL parser writes an IPv6 address in the compressed lower case form, and an embedded dotted IPv4 as two groups)
  let h;
  try {
    h = new URL(`http://[${a}]/`).hostname.slice(1, -1);
  } catch {
    return null;                 // (net.isIPv6 took it and the URL parser did not: no address is no reason for a 500 on a header an attacker writes)
  }
  const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (!m) return h;
  const hi = parseInt(m[1], 16);
  const lo = parseInt(m[2], 16);
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}
