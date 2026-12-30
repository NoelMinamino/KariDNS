// Keys: the ISC `Private-key-format: v1.x` text that cryptokeys.content holds (PowerDNS stores it so).  0.8: the signer does no key arithmetic of its own (no
// node:crypto): karidns-signzone reads the text, makes the keys (`keygen`), gives the DNSKEY RDATA and the key tag of a key (`key dnskey`) and signs (`sign`).
// The key text reaches it on descriptor 3 (`--keys-fd 3`), never through an argv word, the environment or a file: the records are keyRecords() below.
// Algorithms (IANA "DNS Security Algorithm Numbers", whose status columns RFC 9904 made canonical): 8 and 10 (RFC 5702), 13 and 14 (RFC 6605), 15 and 16 (RFC 8080),
// 18 (MLDSA44, draft-westerbaan-dnssec-mldsa-04: needs OpenSSL 3.5 or later where karidns-signzone runs).  5 and 7 (RSA/SHA-1) are MUST NOT for signing (RFC 9904 /
// RFC 9905) and refused, as are the others.

// the algorithms a key request may ask for, with their mnemonics
export const ALGORITHMS = new Map([
  [8, 'RSASHA256'],
  [10, 'RSASHA512'],
  [13, 'ECDSAP256SHA256'],
  [14, 'ECDSAP384SHA384'],
  [15, 'ED25519'],
  [16, 'ED448'],
  [18, 'MLDSA44'],
]);

// RSA key sizes for new keys (decision G1-D6: 2048 to 4096 bits; karidns-signzone keygen refuses others)
export const RSA_BITS = Object.freeze({ min: 2048, max: 4096 });

// The words before the ids in the message of an enable request whose new keys are in cryptokeys while its zone is not signed yet, `stored keys: cryptokeys 12,13`
// (review W1-L1, 0.7): the database layers write it with the INSERT, pipeline.js reads the ids back to sign with those keys on the next try.
export const STORED_KEYS = 'stored keys: cryptokeys ';
// the note itself in a message (a regular expression for JavaScript, SQLite3 and PostgreSQL alike; one group, the whole note)
export const STORED_KEYS_RE = `(${STORED_KEYS}[0-9]+(,[0-9]+)*)`;

// The message of an enable request that failed while its keys are kept (the note first: a message is clipped at its end).  The database layers use it
// too, so that a failure recorded later (the zone kept changing, a database error) never loses the note (finishRequest).
export const KEPT_HEAD = 'the zone is not signed, the new keys are kept (';
export const KEPT_TAIL = '; a new enable request of the zone signs with them): ';
export function keptMessage(note, message) {
  return `${KEPT_HEAD}${note}${KEPT_TAIL}${message}`;
}

// finishRequest(state 'failed', message) of a request whose message holds the note and the new message does not: the note is kept in front of it.  null: as it is.
// (a missing message is an empty one, as the PostgreSQL statement has it)
export function keepStoredNote(old, state, message) {
  if (state !== 'failed' || typeof old !== 'string' || (typeof message === 'string' && message.includes(STORED_KEYS))) return null;
  const m = new RegExp(STORED_KEYS_RE).exec(old);
  return m ? keptMessage(m[1], message ?? '') : null;
}

// the row ids of the note in a message, [] when there is none
export function noteIds(message) {
  const m = typeof message === 'string' ? new RegExp(STORED_KEYS_RE).exec(message) : null;
  return m ? m[1].slice(STORED_KEYS.length).split(',').map(Number) : [];
}

// the name of an algorithm in a message: "13 (ECDSAP256SHA256)"
export function algorithmText(alg) {
  return ALGORITHMS.has(alg) ? `${alg} (${ALGORITHMS.get(alg)})` : String(alg);
}

// NOTE (H7-S3, R3: wontfix, on purpose): the key material is not zeroed in memory.  The private key text comes from the database as an immutable JavaScript string
// (pipeline.js reads the row), and a Buffer made from it neither reaches the string nor the copies the garbage collector made.  What the signer does instead: no key
// file is written at all since 0.8 (the text goes to karidns-signzone over a pipe, which wipes its buffers), and a key never goes into a log or an error message.

// the longest key text a record may carry (karidns-signzone reads at most 64 KiB of key text for a key; an RSA-4096 key is about 3.3 KB)
export const KEY_TEXT_MAX = 65536;

// The DNSKEY flag ADT, Authoritative Delegation Types (draft-ietf-dnsop-delext section 6.1), and the role of a key, which the flag does not change
export const ADT = 2;
export const isKsk = (k) => (k.flags & 1) === 1;

// A key a run passes to karidns-signzone: { flags, content, active, published }.  Throws for a key that cannot be passed (the message holds no key material).
export function checkKey(k) {
  if (![256, 257, 256 | ADT, 257 | ADT].includes(k.flags)) throw new Error(`the key has flags ${k.flags}, 256 or 257 (258 or 259 with the ADT flag) is expected`);
  if (typeof k.content !== 'string' || k.content.length === 0) throw new Error('the key has no content');
  if (Buffer.byteLength(k.content) > KEY_TEXT_MAX) throw new Error('the key content is too long');
}

// The records of a key descriptor (karidns-signzone `sign --keys-fd` and `key dnskey --keys-fd`): for each key "FLAGS ACTIVE PUBLISHED LENGTH\n", then LENGTH octets
// of key text and a line feed.  The length frames the text, so nothing in it can start a record of its own.
export function keyRecords(keys) {
  const parts = [];
  for (const k of keys) {
    checkKey(k);
    parts.push(`${k.flags} ${k.active ? 1 : 0} ${k.published || k.active ? 1 : 0} ${Buffer.byteLength(k.content)}\n${k.content}\n`);
  }
  return parts.join('');
}

// The output of `karidns-signzone key dnskey` (one JSON object per line, one line per record, in their order) -> [{ algorithm, tag, flags, rdata } | { error }] of n keys;
// throws when it is not that.  rdata: "FLAGS 3 ALG BASE64", the DNSKEY RDATA in presentation form.
export function parseKeyInfo(stdout, n) {
  const lines = String(stdout).split('\n').filter((l) => l.trim() !== '');
  if (lines.length !== n) throw new Error(`karidns-signzone key dnskey gave ${lines.length} answer(s) for ${n} key(s)`);
  return lines.map((l) => {
    let o;
    try { o = JSON.parse(l); } catch { throw new Error('karidns-signzone key dnskey gave a line that is not JSON'); }
    if (typeof o?.error === 'string') return { error: o.error };
    const rd = typeof o?.dnskey === 'string' ? /^(\d{1,5}) 3 (\d{1,3}) ([A-Za-z0-9+/]+={0,2})$/.exec(o.dnskey) : null;
    if (!rd || !Number.isInteger(o.tag) || o.tag < 0 || o.tag > 65535 || Number(rd[1]) !== o.flags || Number(rd[2]) !== o.algorithm) {
      throw new Error('karidns-signzone key dnskey gave an answer without a DNSKEY');
    }
    return { algorithm: o.algorithm, tag: o.tag, flags: o.flags, rdata: o.dnskey };
  });
}

// The output of `karidns-signzone keygen --json` (without a key directory: no files) -> { algorithm, tag, flags, content }; the key must be the one asked for.
export function parseNewKey(stdout, { algorithm, flags }) {
  let o;
  try { o = JSON.parse(String(stdout).trim()); } catch { o = null; }
  if (!o || typeof o.content !== 'string' || !Number.isInteger(o.tag)) throw new Error('karidns-signzone keygen gave no key');
  if (o.algorithm !== algorithm || o.flags !== flags) throw new Error(`karidns-signzone keygen made a key of algorithm ${o.algorithm} with flags ${o.flags}, not ${algorithm} with ${flags}`);
  return { algorithm: o.algorithm, tag: o.tag, flags: o.flags, content: o.content };
}
