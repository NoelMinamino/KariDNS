// The sealed texts of the stateless mode (0.8; docs/karidns-api.md, "STATELESS MODE").  The service keeps no list of servers and no account: the browser holds them, sealed
// under a key only this host has.  The sealed text alone tells nothing, and the host alone knows no server.
//
//   kfs1.<key id>.<iv>.<ciphertext>.<tag>        (base64url without padding; the key id is 16 hex digits)
//
// AES-256-GCM (symmetric, so nothing here rests on a classical public key algorithm), a random 96-bit IV for every seal (NIST SP 800-38D section 8.2.2: at most 2^32 seals
// under one key), the full 128-bit tag.  The associated data binds the version, the purpose and the key id, so a text of one purpose does not open as another.
// Every text that does not open gives the same null: which check failed is told to nobody.

import crypto from 'node:crypto';
import path from 'node:path';
import { readKeyFile, writeKeyFile, loadKeyFile } from './crypto.js';
import { syncDir } from './setup.js';

export const VERSION_TAG = 'kfs1';
// servers: a list; entry: one server that was enrolled just now; changes: profiles that karidns-ctrl has changed
export const PURPOSES = Object.freeze({ servers: 'servers', entry: 'entry', changes: 'changes', operator: 'operator' });
export const MAX_PLAIN = 1 << 20;                                      // octets of the document in a sealed text (100 servers with a next key each: 822 KiB at most)
export const MAX_SEALED = Math.ceil((MAX_PLAIN * 4) / 3) + 128;        // characters of the sealed text

const IV_LEN = 12;
const TAG_LEN = 16;
const FORM = /^kfs1\.([0-9a-f]{16})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{22})$/;

const aad = (purpose, kid) => Buffer.from(`karidns-seal\0${VERSION_TAG}\0${purpose}\0${kid}`);
// the name of a key: it says which key a text was sealed with and nothing about the key (32 random bytes behind a hash of its own domain)
export const keyId = (key) => crypto.createHash('sha256').update('karidns-seal-key-id\0').update(key).digest('hex').slice(0, 16);

// base64url in its one canonical form (the unused bits of the last character are zero), or null: a sealed text cannot be written in two ways
function unb64(text) {
  const b = Buffer.from(text, 'base64url');
  return b.toString('base64url') === text ? b : null;
}

export class Sealer {
  // key: the 32 bytes of seal-key-file; old: the key before a rotation, or null.  Everything is sealed with key; old only opens lists of servers.
  constructor(key, old = null) {
    this.keys = [key, old].filter(Boolean).map((k) => {
      if (!Buffer.isBuffer(k) || k.length !== 32) throw new Error('a sealing key has 32 bytes');
      return { id: keyId(k), key: k };
    });
    this.id = this.keys[0].id;
  }

  // doc (a JSON value) -> the sealed text; throws RangeError when it is larger than MAX_PLAIN
  seal(purpose, doc) {
    if (!Object.hasOwn(PURPOSES, purpose)) throw new Error(`seal: unknown purpose ${purpose}`);
    const plain = Buffer.from(JSON.stringify(doc), 'utf8');
    try {
      if (plain.length > MAX_PLAIN) throw new RangeError(`a sealed document is limited to ${MAX_PLAIN} octets`);
      const iv = crypto.randomBytes(IV_LEN);
      const c = crypto.createCipheriv('aes-256-gcm', this.keys[0].key, iv, { authTagLength: TAG_LEN });
      c.setAAD(aad(purpose, this.id));
      const ct = Buffer.concat([c.update(plain), c.final()]);
      return [VERSION_TAG, this.id, ...[iv, ct, c.getAuthTag()].map((b) => b.toString('base64url'))].join('.');
    } finally {
      plain.fill(0);
    }
  }

  // -> { doc, current (sealed with the current key) } or null
  open(purpose, text) {
    if (typeof text !== 'string' || text.length > MAX_SEALED) return null;
    const m = FORM.exec(text);
    if (!m) return null;
    // the old key opens lists of servers only.  A rotation ends every account made before it (the way to revoke one), and an entry or a change is used at once: none waits for a restart
    const k = this.keys.find((e, i) => e.id === m[1] && (i === 0 || purpose === PURPOSES.servers));
    const [iv, ct, tag] = m.slice(2).map(unb64);
    if (!k || !iv || !ct || !tag) return null;
    let head = null;
    let tail = null;
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', k.key, iv, { authTagLength: TAG_LEN });
      d.setAAD(aad(purpose, k.id));
      d.setAuthTag(tag);
      head = d.update(ct);
      tail = d.final();                                                 // (throws when the tag does not match: nothing of head is used before this)
      return { doc: JSON.parse(Buffer.from(head).toString('utf8')), current: k.id === this.id };
    } catch {
      return null;
    } finally {
      head?.fill(0);
      tail?.fill(0);
    }
  }
}

// ---- the key file (64 hex digits, mode 0600, crypto.js) and <file>.old after a rotation
const missing = (fn) => { try { return fn(); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };

// -> a Sealer.  The key is made when there is none, but never beside a key of an earlier rotation: a lost key file is a mistake to look at, not a reason for a new key.
export function loadSealer(file, fs, { uid, create = true } = {}) {
  const old = missing(() => readKeyFile(`${file}.old`, fs, uid));
  const key = create && !old ? loadKeyFile(file, fs, uid) : readKeyFile(file, fs, uid);
  return new Sealer(key, old);
}

// A new key; the one before is kept as <file>.old and still opens lists of servers (POST /fleet/import seals them again).  There is a key under `file` at every moment: the
// old one gets its second name first, then the new one replaces it in one step.  -> { id, old }
export function rotateSealKey(file, fs, uid) {
  const now = readKeyFile(file, fs, uid);
  const next = `${file}.new`;
  const old = `${file}.old`;
  if (missing(() => fs.lstatSync(old))) {
    const same = readKeyFile(old, fs, uid).equals(now);                 // (a run that stopped after the link: .old is the key in use, go on)
    if (!same) throw new Error(`${old} is there: delete it once every list was sealed again (POST /api/v1/fleet/import), then rotate`);
  } else {
    fs.linkSync(file, old);
  }
  fs.rmSync(next, { force: true });                                     // (left by a run that stopped: it was never the key)
  const key = crypto.randomBytes(32);
  writeKeyFile(next, key, fs);
  fs.renameSync(next, file);
  syncDir(path.dirname(file), fs);
  return { id: keyId(key), old };
}
