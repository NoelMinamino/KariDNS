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

// The address in one entry of X-Forwarded-For (or in the peer's text) that may carry a port: a proxy that writes the client's socket address gives `203.0.113.5:54321`, or
// `[2001:db8::1]:54321` for IPv6 (RFC 7239 section 6 writes a node the same way: an IPv6 address is in brackets, the port after the `]`; the brackets alone, `[2001:db8::1]`, are
// allowed too, only around an IPv6 address: `[192.0.2.1]:80` is no node).  An IPv6 address may end in a zone id (`%eth0`: RFC 4007 section 11.2, the characters of RFC 6874), inside the
// brackets or bare; it is dropped.  -> the canonical address (canonicalIp), or null: no address, a zone id that is no zone id (`2001:db8::1%x:99999`), or a port that is no number
// of 1 to 65535 (`:`, `:0`, `:65536`, `:80x`, any text after the `]`).  A bare IPv6 address is never taken for `host:port`: only an IPv4 address (one colon, never in an IPv6 text) or
// the bracketed form carries a port.  The caller keeps what is null as it was written, as it does for `local`; such an entry is never equal to an entry of `trusted-proxy`.
export function addressOfNode(text) {
  const t = String(text ?? '').trim();
  const portOk = (p) => p === undefined || (/^\d{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535);
  const ipv6 = (a) => {
    // (a zone id belongs to an IPv6 address and ends the text; split at the first '%' so a long run of ':' without '%' is O(n), never O(n^2))
    const k = a.indexOf('%');
    const c = k > 0 ? a.indexOf(':') : -1;
    const addr = c >= 0 && c < k && /^[0-9A-Za-z._~-]+$/.test(a.slice(k + 1)) ? a.slice(0, k) : a;
    return canonicalIp(addr);
  };
  const br = /^\[([^\]]*)\](?::(.*))?$/.exec(t);
  if (br) return br[1].includes(':') && portOk(br[2]) ? ipv6(br[1]) : null;
  const v4 = /^([0-9.]+):(.*)$/.exec(t);
  if (v4 && net.isIPv4(v4[1])) return portOk(v4[2]) ? v4[1] : null;     // (not an IPv4 address before the colon: a bare IPv6 address, `2001:db8::1`, is no `host:port`)
  return ipv6(t);
}
