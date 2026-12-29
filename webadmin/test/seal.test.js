// The sealed texts of the stateless mode (seal.js): nothing opens without the key, nothing that was changed opens, a purpose is not another purpose, the rotation of the key.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Sealer, keyId, loadSealer, rotateSealKey, PURPOSES, MAX_PLAIN, MAX_SEALED } from '../lib/seal.js';
import { rmDir } from './helpers.js';

const key = (n) => Buffer.alloc(32, n);
const DOC = { v: 1, servers: [{ id: 'ns1', endpoint: '192.0.2.1:8953', notes: 'a secret place, 東京' }] };
const withDir = (fn) => () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kw-seal-'));
  try { fn(path.join(dir, 'seal.key'), dir); } finally { rmDir(dir); }
};

test('seal and open: the same document back, a new IV every time, nothing readable in the text', () => {
  const s = new Sealer(key(1));
  const a = s.seal('servers', DOC);
  const b = s.seal('servers', DOC);
  assert.deepEqual(s.open('servers', a), { doc: DOC, current: true });
  assert.notEqual(a.split('.')[2], b.split('.')[2], 'the IV');
  assert.notEqual(a.split('.')[3], b.split('.')[3], 'the ciphertext');
  assert.match(a, /^kfs1\.[0-9a-f]{16}\.[\w-]{16}\.[\w-]+\.[\w-]{22}$/);
  for (const part of a.split('.')) assert.ok(!Buffer.from(part, 'base64url').includes('192.0.2.1'));
  // the format, written out here a second time with node:crypto alone
  const [tag, kid, iv, ct, auth] = a.split('.');
  assert.equal(kid, crypto.createHash('sha256').update('karidns-seal-key-id\0').update(key(1)).digest('hex').slice(0, 16));
  const d = crypto.createDecipheriv('aes-256-gcm', key(1), Buffer.from(iv, 'base64url'));
  d.setAAD(Buffer.from(`karidns-seal\0${tag}\0servers\0${kid}`));
  d.setAuthTag(Buffer.from(auth, 'base64url'));
  assert.deepEqual(JSON.parse(Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()])), DOC);
});

test('a stolen text without the key does not open, also when it claims to be sealed with another key', () => {
  const text = new Sealer(key(1)).seal('servers', DOC);
  const thief = new Sealer(key(2));
  assert.equal(thief.open('servers', text), null);
  assert.equal(thief.open('servers', text.replace(keyId(key(1)), keyId(key(2)))), null, 'the key id is only a name');
});

test('every changed part is refused: version, key id, IV, ciphertext, tag, purpose', () => {
  const s = new Sealer(key(1));
  const text = s.seal('servers', DOC);
  const parts = text.split('.');
  for (const i of [2, 3, 4]) {
    const raw = Buffer.from(parts[i], 'base64url');
    for (const at of [0, raw.length - 1]) {
      const bad = Buffer.from(raw);
      bad[at] ^= 1;
      assert.equal(s.open('servers', parts.with(i, bad.toString('base64url')).join('.')), null, `part ${i}, octet ${at}`);
    }
  }
  assert.equal(s.open('operator', text), null, 'the purpose is bound');
  assert.equal(s.open('servers', text.replace('kfs1', 'kfs2')), null);
  assert.equal(s.open('servers', parts.with(1, '0'.repeat(16)).join('.')), null);
  assert.equal(s.open('servers', parts.with(4, parts[4].slice(0, 6)).join('.')), null, 'a short tag');
  assert.equal(s.open('servers', parts.with(3, '').join('.')), null);
  for (const v of ['', 'x', null, undefined, 5, {}, `${text} `, `${text}\n`, `${text}.`, text.repeat(2), 'A'.repeat(MAX_SEALED + 1)]) assert.equal(s.open('servers', v), null);
  // the last character of the tag has 4 unused bits: a second spelling of the same tag is refused
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const other = parts[4].slice(0, -1) + abc[abc.indexOf(parts[4].at(-1)) + 1];
  assert.ok(Buffer.from(other, 'base64url').equals(Buffer.from(parts[4], 'base64url')));
  assert.equal(s.open('servers', parts.with(4, other).join('.')), null);
});

test('limits and mistakes of the caller', () => {
  const s = new Sealer(key(1));
  assert.throws(() => s.seal('servers', 'x'.repeat(MAX_PLAIN)), RangeError);
  assert.ok(s.seal('servers', 'x'.repeat(MAX_PLAIN - 2)).length <= MAX_SEALED);
  assert.throws(() => s.seal('other', {}), /unknown purpose/);
  assert.throws(() => new Sealer(Buffer.alloc(31)), /32 bytes/);
  assert.throws(() => new Sealer('x'.repeat(32)), /32 bytes/);
});

test('the key before a rotation opens lists of servers and nothing else', () => {
  const before = new Sealer(key(1));
  const after = new Sealer(key(2), key(1));
  assert.deepEqual(after.open('servers', before.seal('servers', DOC)), { doc: DOC, current: false });
  for (const purpose of Object.keys(PURPOSES).filter((p) => p !== 'servers')) {
    assert.equal(after.open(purpose, before.seal(purpose, { v: 1 })), null, purpose);
    assert.deepEqual(after.open(purpose, after.seal(purpose, { v: 1 })), { doc: { v: 1 }, current: true }, purpose);
  }
  assert.equal(after.seal('servers', DOC).split('.')[1], keyId(key(2)));
});

test('the key file: made once with mode 0600, rotated without a moment without a key', { skip: process.platform === 'win32' && 'no file modes here' }, withDir((file, dir) => {
  assert.throws(() => loadSealer(file, fs, { create: false }), { code: 'ENOENT' });
  const one = loadSealer(file, fs);
  assert.equal(loadSealer(file, fs).id, one.id);
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const text = one.seal('servers', DOC);
  fs.writeFileSync(`${file}.new`, 'left by a run that stopped');
  const r = rotateSealKey(file, fs);
  assert.equal(r.old, `${file}.old`);
  const two = loadSealer(file, fs);
  assert.equal(two.id, r.id);
  assert.notEqual(two.id, one.id);
  assert.equal(two.open('servers', text).current, false);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['seal.key', 'seal.key.old']);
  // the old key is still needed: no second rotation over it; a run that stopped after the link goes on
  assert.throws(() => rotateSealKey(file, fs), /delete it once every list was sealed again/);
  fs.rmSync(`${file}.old`);
  fs.linkSync(file, `${file}.old`);
  assert.notEqual(rotateSealKey(file, fs).id, two.id);
  // the key is gone and an old one is there: a mistake to look at, no new key
  fs.rmSync(file);
  assert.throws(() => loadSealer(file, fs), { code: 'ENOENT' });
  assert.ok(!fs.existsSync(file));
  fs.writeFileSync(file, 'not a key\n', { mode: 0o600 });
  assert.throws(() => loadSealer(file, fs), /64 hex digits/);
}));
