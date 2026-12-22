// Where a webhook may be sent (0.8).  A destination is a URL a global master typed, and the service connects to it from inside the operator's network: without a check it
// could be made to talk to the database, a metadata service or the control port of something else (server-side request forgery).  Only public unicast addresses are allowed;
// anything else needs an entry of `webhook-allow` in the configuration file, never something the API can write.
//
// The rule is applied to the ADDRESS that is connected to, not to the name: resolve() is the `lookup` of the connection itself, so what was checked is what is used and a
// name that answers differently a moment later (DNS rebinding) changes nothing.  Node does not call `lookup` for a URL that holds an address, so checkUrl() looks at that
// one before a connection is made.

import dns from 'node:dns';
import net from 'node:net';
import { canonicalIp } from './ip.js';

const familyOf = (a) => (net.isIPv6(a) ? 'ipv6' : 'ipv4');

// A set of networks, one BlockList per family: a BlockList compares an IPv4 address with its IPv6 networks too, as ::ffff:a.b.c.d, so in one list ::/0 would hold 127.0.0.1.
class Nets {
  constructor(list) {                                   // [[address, bits]]
    this.ipv4 = new net.BlockList();
    this.ipv6 = new net.BlockList();
    for (const [a, bits] of list) this[familyOf(a)].addSubnet(a, bits, familyOf(a));
  }

  has(a) { return this[familyOf(a)].check(a, familyOf(a)); }
}
const netsOf = (texts) => new Nets(texts.map((t) => t.split('/')).map(([a, bits]) => [a, Number(bits)]));

// IPv4: the special-purpose networks of RFC 6890 and its registry that are not globally reachable, and multicast
const V4_BAD = netsOf(['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.31.196.0/24',
  '192.52.193.0/24', '192.88.99.0/24', '192.168.0.0/16', '192.175.48.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4']);
// IPv6: only the global unicast space is public (so ::, ::1, fc00::/7, fe80::/10, fec0::/10, ff00::/8, 100::/64, 64:ff9b:1::/48 and what is not assigned are not), without
// the networks in it that are special: the IETF protocol assignments (Teredo is one), documentation, and 6to4, which carries an IPv4 address
const V6_GOOD = netsOf(['2000::/3']);
const V6_BAD = netsOf(['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20']);
const NAT64 = netsOf(['64:ff9b::/96']);
// no destination of a TCP connection, whatever the configuration allows: "this host", multicast, the reserved space and broadcast
const NEVER = netsOf(['0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4', '::/128', 'ff00::/8']);

// the IPv4 address in the last 32 bits of a canonical IPv6 text of 64:ff9b::/96 (RFC 6052: the well-known prefix of a NAT64)
function nat64Address(a) {
  const tail = a.slice('64:ff9b::'.length).split(':');
  const lo = parseInt(tail.at(-1) || '0', 16);
  const hi = tail.length > 1 ? parseInt(tail[0], 16) : 0;
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

// a: the canonical text of an address (canonicalIp: an IPv4-mapped IPv6 address is the IPv4 one)
export function isPublic(a) {
  if (net.isIPv4(a)) return !V4_BAD.has(a);
  if (NAT64.has(a)) return !V4_BAD.has(nat64Address(a));
  return V6_GOOD.has(a) && !V6_BAD.has(a);
}

const HOST = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/;

// The value of `webhook-allow`: host names, addresses and networks (CIDR), separated by commas.  -> [{ host } | { net, bits }], canonical; throws
export function parseAllow(v) {
  const out = [];
  for (const e of v.split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^([0-9A-Fa-f:.]+)(?:\/(\d{1,3}))?$/.exec(e);
    const a = m && canonicalIp(m[1]);
    if (a) {
      const max = net.isIPv6(a) ? 128 : 32;
      const bits = m[2] === undefined ? max : Number(m[2]);
      if (bits > max || (m[2] !== undefined && net.isIPv6(m[1]) && max === 32)) throw new Error(`expected a network like 10.1.0.0/16 or fd00:1::/32, got ${JSON.stringify(e)}`);
      out.push({ net: a, bits });
      continue;
    }
    const h = e.toLowerCase().replace(/\.$/, '');
    // (a last label of digits is an address somebody mistyped, never a host name: the URL parser would not take it as one either)
    if (!HOST.test(h) || /^(\d+|0x[0-9a-f]*)$/.test(h.split('.').at(-1))) throw new Error(`expected host names, addresses or networks (10.1.0.0/16) separated by commas, got ${JSON.stringify(e)}`);
    out.push({ host: h });
  }
  return out;
}

// the host of a URL: { name } (lower case, no final dot) or { address } (canonical)
export function hostOf(url) {
  const h = url.hostname;
  const a = canonicalIp(h.startsWith('[') ? h.slice(1, -1) : h);
  return a ? { address: a } : { name: h.toLowerCase().replace(/\.$/, '') };
}

export class Guard {
  // allow: the list of parseAllow(); http: may an entry of it be reached with plain http; lookup: dns.lookup (the tests give their own)
  constructor({ allow = [], http = false, lookup = dns.lookup } = {}) {
    this.hosts = new Set(allow.filter((e) => e.host).map((e) => e.host));
    this.nets = new Nets(allow.filter((e) => e.net).map((e) => [e.net, e.bits]));
    this.http = http;
    this.lookup = lookup;
  }

  // may this address be connected to?  named: the URL has a host name that is in the list
  addressAllowed(a, named = false) {
    if (NEVER.has(a)) return false;
    return named || this.nets.has(a) || isPublic(a);
  }

  // What can be said about a URL without asking the DNS: -> the reason it is refused, or null.  Asked when a destination is saved and again before every connection (the
  // configuration may have changed since).
  checkUrl(text) {
    let u;
    try { u = new URL(text); } catch { return 'not a URL'; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return 'only https URLs are allowed';
    if (u.username || u.password) return 'a URL with a user name or password is not allowed (the signature authenticates the request)';
    if (u.hash) return 'a URL with a fragment is not allowed';
    const h = hostOf(u);
    if (!h.address && !HOST.test(h.name)) return 'the host of the URL is not a host name';
    if (u.protocol === 'http:') {
      if (!this.http) return 'only https URLs are allowed (webhook-allow-http is off)';
      // plain http is for the destinations the configuration names, not for the Internet: by name, or by the network (the address of a name is looked at in resolve())
      if (h.address && !this.nets.has(h.address)) return 'plain http is allowed to the entries of webhook-allow only';
    }
    if (h.address && !this.addressAllowed(h.address)) return `the address ${h.address} is not a public one and not in webhook-allow of the configuration file`;
    return null;
  }

  // The `lookup` option of the connection to `url`: resolves the name and answers with addresses that have all been checked, or fails.  One bad address refuses them all: a
  // name that mixes public and private addresses is what an attacker makes, not a receiver.
  resolver(url) {
    const { name } = hostOf(url);
    const named = this.hosts.has(name);
    const plain = url.protocol === 'http:';
    return (hostname, options, cb) => {
      this.lookup(hostname, { ...options, all: true }, (err, list) => {
        if (err) { cb(err); return; }
        const found = list.map((e) => canonicalIp(e.address));
        const bad = found.find((a) => !a || !this.addressAllowed(a, named) || (plain && !named && !this.nets.has(a)));
        if (bad !== undefined || found.length === 0) {
          cb(Object.assign(new Error(found.length === 0 ? `${name} has no address`
            : `${name} has the address ${bad}, which is not ${plain ? '' : 'a public one and not '}in webhook-allow of the configuration file`), { code: 'EWEBHOOKADDRESS' }));
          return;
        }
        const answer = found.map((address) => ({ address, family: net.isIPv6(address) ? 6 : 4 }));
        if (options.all) cb(null, answer);
        else cb(null, answer[0].address, answer[0].family);
      });
    };
  }
}
