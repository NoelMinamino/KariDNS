// The key records and answers of karidns-signzone (keys.js), and (when the tree has a built karidns-signzone, or KARIDNS_SIGNZONE names one) the real `key dnskey`
// against real keys: signer/test/fixtures/keys.json holds the output of dnssec-keygen 9.20 (the .private and .key files) and of PowerDNS 5.1 (cryptokeys.content,
// pdnsutil export-zone-dnskey and the key tag pdnsutil shows).  The DNSKEY RR and the key tag karidns-signzone gives must be theirs.  Algorithm 18: the example of
// draft-westerbaan-dnssec-mldsa-04 section 6 (key tag 59829); it SKIPs without OpenSSL 3.5, except with KARIDNS_REQUIRE_MLDSA=1 (a host that must have it).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { runChild } from '../../node/lib/run.js';
import { ALGORITHMS, RSA_BITS, algorithmText, checkKey, keyRecords, parseKeyInfo, parseNewKey, KEY_TEXT_MAX } from '../lib/keys.js';
import { MLDSA44_PROBE } from '../lib/cli.js';

const FX = JSON.parse(fs.readFileSync(new URL('./fixtures/keys.json', import.meta.url), 'utf8'));
// "257 3 13 base64" (the .key file wraps the base64 in groups of 56 characters)
const rdataOf = (line) => {
  const w = line.trim().split(/\s+/).slice(line.includes(' IN ') ? 3 : 2);
  return `${w[0]} ${w[1]} ${w[2]} ${w.slice(3).join('')}`;
};
const keyRR = (text) => rdataOf(text.split('\n').find((l) => / DNSKEY /.test(l) && !l.startsWith(';')));

test('the algorithms a request may ask for: 8, 10, 13 to 16 and 18 (MLDSA44); never 5, 7, 12, 17, 19, 23', () => {
  assert.deepEqual([...ALGORITHMS.keys()], [8, 10, 13, 14, 15, 16, 18]);
  assert.equal(ALGORITHMS.get(18), 'MLDSA44');
  for (const a of [5, 7, 12, 17, 19, 23]) assert.ok(!ALGORITHMS.has(a));
  assert.equal(algorithmText(13), '13 (ECDSAP256SHA256)');
  assert.equal(algorithmText(18), '18 (MLDSA44)');
  assert.equal(algorithmText(99), '99');
  assert.deepEqual(RSA_BITS, { min: 2048, max: 4096 });
});

test('the fixtures cover every algorithm but 18, both flags, and both makers', () => {
  const algs = new Set([...FX.bind, ...FX.powerdns].map((k) => k.algorithm));
  assert.deepEqual([...algs].sort((a, b) => a - b), [8, 10, 13, 14, 15, 16]);
  assert.ok(FX.bind.some((k) => k.flags === 257) && FX.bind.some((k) => k.flags === 256));
  assert.ok(FX.powerdns.some((k) => k.flags === 257) && FX.powerdns.some((k) => k.flags === 256));
});

test('key records: the header, the length in octets (not characters), the text, a line feed', () => {
  const t = 'Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAA\n';
  assert.equal(keyRecords([{ flags: 257, content: t, active: true, published: true }]), `257 1 1 ${t.length}\n${t}\n`);
  // published-only, and an active key is published
  assert.equal(keyRecords([{ flags: 256, content: 'x', active: false, published: true }, { flags: 256, content: 'y', active: true, published: false }]), '256 0 1 1\nx\n256 1 1 1\ny\n');
  // a text that looks like a header does not start a record: the length frames it
  assert.equal(keyRecords([{ flags: 256, content: '256 1 1 5\nevil', active: true }]), '256 1 1 14\n256 1 1 5\nevil\n');
  assert.equal(keyRecords([{ flags: 256, content: 'é', active: true }]), '256 1 1 2\né\n');
  assert.equal(keyRecords([]), '');
});

test('a key that cannot be passed is refused, without its text in the message', () => {
  assert.throws(() => checkKey({ flags: 0, content: 'x' }), /flags 0, 256 or 257/);
  assert.throws(() => checkKey({ flags: 385, content: 'x' }), /flags 385/);
  assert.throws(() => checkKey({ flags: 256, content: '' }), /no content/);
  assert.throws(() => checkKey({ flags: 256, content: null }), /no content/);
  assert.throws(() => checkKey({ flags: 256, content: 'x'.repeat(KEY_TEXT_MAX + 1) }), /too long/);
  assert.throws(() => keyRecords([{ flags: 256, content: 'SECRETSECRET', active: true }, { flags: 7, content: 'SECRETSECRET' }]), (e) => !e.message.includes('SECRET'));
});

test('the answers of key dnskey', () => {
  const out = '{"algorithm":13,"tag":12443,"flags":257,"warnings":0,"dnskey":"257 3 13 AQID"}\n{"error":"algorithm 5 (RSA/SHA-1) is refused"}\n';
  assert.deepEqual(parseKeyInfo(out, 2), [{ algorithm: 13, tag: 12443, flags: 257, rdata: '257 3 13 AQID' }, { error: 'algorithm 5 (RSA/SHA-1) is refused' }]);
  assert.deepEqual(parseKeyInfo('', 0), []);
  assert.throws(() => parseKeyInfo(out, 3), /2 answer\(s\) for 3 key\(s\)/);
  assert.throws(() => parseKeyInfo('not json\n', 1), /not JSON/);
  assert.throws(() => parseKeyInfo('null\n', 1), /without a DNSKEY/);
  assert.throws(() => parseKeyInfo('{"algorithm":13,"tag":1,"flags":257,"dnskey":"256 3 13 AQID"}\n', 1), /without a DNSKEY/);       // flags differ
  assert.throws(() => parseKeyInfo('{"algorithm":8,"tag":1,"flags":257,"dnskey":"257 3 13 AQID"}\n', 1), /without a DNSKEY/);       // algorithm differs
  assert.throws(() => parseKeyInfo('{"algorithm":13,"tag":70000,"flags":257,"dnskey":"257 3 13 AQID"}\n', 1), /without a DNSKEY/);
  assert.throws(() => parseKeyInfo('{"algorithm":13,"tag":1,"flags":257,"dnskey":"257 3 13 not base64"}\n', 1), /without a DNSKEY/);
  assert.throws(() => parseKeyInfo('{"algorithm":13,"tag":1,"flags":257}\n', 1), /without a DNSKEY/);
});

test('the answer of keygen --json: the key asked for', () => {
  const j = (o) => JSON.stringify({ algorithm: 13, tag: 7, flags: 257, dnskey: 'AQID', content: 'Private-key-format: v1.2\n', ...o });
  assert.deepEqual(parseNewKey(`${j()}\n`, { algorithm: 13, flags: 257 }), { algorithm: 13, tag: 7, flags: 257, content: 'Private-key-format: v1.2\n' });
  assert.throws(() => parseNewKey(j(), { algorithm: 13, flags: 256 }), /flags 257, not 13 with 256/);
  assert.throws(() => parseNewKey(j({ algorithm: 8 }), { algorithm: 13, flags: 257 }), /algorithm 8/);
  assert.throws(() => parseNewKey('Kexample.test.+013+00007\n', { algorithm: 13, flags: 257 }), /gave no key/);
  assert.throws(() => parseNewKey(j({ content: 1 }), { algorithm: 13, flags: 257 }), /gave no key/);
  assert.throws(() => parseNewKey(j({ tag: '7' }), { algorithm: 13, flags: 257 }), /gave no key/);
});

// ---- the real karidns-signzone ----
const SZ = process.env.KARIDNS_SIGNZONE || new URL('../../karidns-signzone', import.meta.url).pathname;
const haveSz = process.platform !== 'win32' && fs.existsSync(SZ);
const dnskey = async (keys) => {
  const r = await runChild(SZ, ['key', 'dnskey', '--keys-fd', '3'], { timeoutMs: 30000, fd3: keyRecords(keys) });
  assert.equal(r.code, 0, r.stderr);
  return parseKeyInfo(r.stdout, keys.length);
};

test('karidns-signzone key dnskey: the DNSKEY RR and key tag of dnssec-keygen 9.20 and PowerDNS 5.1 keys', { skip: !haveSz && 'no built karidns-signzone' }, async () => {
  const keys = [...FX.bind.map((k) => ({ flags: k.flags, content: k.private, active: true, tag: k.tag, rdata: keyRR(k.key) })),
    ...FX.powerdns.map((k) => ({ flags: k.flags, content: k.content, active: true, tag: k.tag, rdata: rdataOf(k.dnskey) }))];
  const got = await dnskey(keys);
  for (let i = 0; i < keys.length; i++) {
    assert.equal(got[i].tag, keys[i].tag, `key ${i}`);
    assert.equal(got[i].rdata, keys[i].rdata, `key ${i}`);
  }
  // the same key with the other flags: another tag (the flags are in the RDATA, RFC 4034 appendix B)
  const k = FX.bind.find((x) => x.algorithm === 13);
  const [a, b] = await dnskey([{ flags: 256, content: k.private, active: true }, { flags: 257, content: k.private, active: true }]);
  assert.notEqual(a.tag, b.tag);
  assert.equal(a.rdata.split(' ')[3], b.rdata.split(' ')[3]);
});

test('karidns-signzone key dnskey: a key it cannot read is an answer of its own, the others are read; no key text in it', { skip: !haveSz && 'no built karidns-signzone' }, async () => {
  const k = FX.bind.find((x) => x.algorithm === 15);
  const got = await dnskey([
    { flags: 256, content: 'Private-key-format: v1.2\nAlgorithm: 5 (RSASHA1)\nModulus: AAAA\n', active: true },
    { flags: 256, content: k.private, active: true },
    { flags: 256, content: 'Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: SECRET-NOT-BASE64!\n', active: true },
  ]);
  assert.ok(got[0].error && /5/.test(got[0].error), JSON.stringify(got[0]));
  assert.equal(got[1].tag, k.tag);
  assert.ok(got[2].error && !got[2].error.includes('SECRET'), JSON.stringify(got[2]));
  // flags the key cannot have (not a zone key, or another bit): refused by karidns-signzone too (records written here: keyRecords refuses them already)
  const raw = [0, 260].map((f) => `${f} 1 1 ${Buffer.byteLength(k.private)}\n${k.private}\n`).join('');
  const rr = await runChild(SZ, ['key', 'dnskey', '--keys-fd', '3'], { timeoutMs: 30000, fd3: raw });
  const [f0, f3] = parseKeyInfo(rr.stdout, 2);
  assert.match(f0.error, /flags 0: 256 or 257/);
  assert.match(f3.error, /flags 260: 256 or 257/);
  // the ADT flag: another key tag of the same key
  const [adt] = await dnskey([{ flags: 259, content: k.private, active: true }]);
  assert.equal(adt.flags, 259);
  assert.match(adt.rdata, /^259 3 15 /);
  assert.equal(adt.tag, k.tag + 259 - k.flags);
});

const haveMldsa = async () => {
  if (!haveSz) return false;
  const [k] = await dnskey([MLDSA44_PROBE]);
  return !k.error;
};

test('karidns-signzone key dnskey: algorithm 18, the example key of draft-westerbaan-dnssec-mldsa-04 (key tag 59829)', { skip: !haveSz && 'no built karidns-signzone' }, async (t) => {
  if (!(await haveMldsa())) {
    assert.ok(process.env.KARIDNS_REQUIRE_MLDSA !== '1', 'KARIDNS_REQUIRE_MLDSA=1: this host must have ML-DSA-44 (OpenSSL 3.5 or later)');
    const [k] = await dnskey([MLDSA44_PROBE]);
    assert.match(k.error, /OpenSSL 3\.5 or later is required for algorithm 18/);           // G1-D4: the refusal says why
    t.skip('this OpenSSL has no ML-DSA-44');
    return;
  }
  const [k] = await dnskey([MLDSA44_PROBE]);
  assert.equal(k.tag, 59829);
  assert.equal(k.algorithm, 18);
  assert.equal(Buffer.from(k.rdata.split(' ')[3], 'base64').length, 1312);          // the bare ML-DSA-44 public key (draft section 3)
});
