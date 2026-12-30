// The argv of every child process.  Pure functions: the settings and the paths in, an array of words out.  No word is ever built from
// text that was not validated (zone names: names.js; numbers: formatted here), and no word is passed through a shell.  No word holds key material:
// the keys go to karidns-signzone on descriptor 3 (keys.js keyRecords).

import { canonicalZone } from '../../node/lib/names.js';
import { ALGORITHMS, RSA_BITS } from './keys.js';

export function tools(cfg) {
  return {
    signzone: cfg['karidns-signzone'],
    zone: cfg['karidns-zone'],
    karicheck: cfg.karicheck,
    karictl: cfg.karictl,
  };
}

// the database words of karidns-zone: never the configuration of the server, only what the signer's own file says
export function dbArgs(cfg) {
  if (cfg.database === 'sqlite3') return ['--no-config', '--sqlite3', cfg['sqlite-file']];
  const a = ['--no-config', '--conninfo-file', cfg['conninfo-file']];
  if (cfg.schema) a.push('--schema', cfg.schema);
  return a;
}

// export --signer: the zone as the input of karidns-signzone sign (the NSEC3 chain and its signatures left out: a zone that was changed since it was signed has no complete
// chain, and the plain export refuses it; 0.8: the ZONEMD and its signature too, the signer makes them again)
export function exportArgv(cfg, zone, outFile) {
  return ['export', '--signer', ...dbArgs(cfg), canonicalZone(zone), outFile];
}

// import --signer; --reload only on PostgreSQL (the reload request is committed with the data); SQLite3 has no request table: karictl does it
export function importArgv(cfg, zone, file) {
  return ['import', '--signer', '--json', ...dbArgs(cfg), canonicalZone(zone), file];
}

export function checkArgv(zone, file) {
  return ['zone', canonicalZone(zone), file];
}

// karictl with the restricted key of the signer (allow-commands { reload-zone; }): its own configuration file, optionally the socket
export function reloadArgv(cfg, zone) {
  return ['-c', cfg['karictl-config'], ...(cfg['karictl-socket'] ? ['-s', cfg['karictl-socket']] : []), 'reload', canonicalZone(zone)];
}

// karidns-signzone keygen -a <alg> [-b <bits>] [-f KSK] [-f ADT] --json [--avoid ALG+TAG,...] <zone>: one key, as JSON on standard output (no key directory: no files).
// avoid: the "<alg>+<tag>" pairs the new key must not have (the keys of the zone and the ones made before it in this run; RFC 4034 appendix B tags are 16 bits,
// not unique): karidns-signzone makes the key again itself (at most 64 times).
export function keygenArgv({ zone, algorithm, bits, ksk, adt = false, avoid = [] }) {
  if (!ALGORITHMS.has(algorithm)) throw new Error(`algorithm ${algorithm} is not supported (${[...ALGORITHMS.keys()].join(', ')} are)`);
  const a = ['keygen', '-a', String(algorithm)];
  if (bits != null) {
    if (algorithm !== 8 && algorithm !== 10) throw new Error('a key size is for the RSA algorithms (8 and 10) only');
    if (!Number.isInteger(bits) || bits < RSA_BITS.min || bits > RSA_BITS.max) throw new Error(`RSA key size must be ${RSA_BITS.min} to ${RSA_BITS.max}`);
    a.push('-b', String(bits));
  }
  if (ksk) a.push('-f', 'KSK');
  if (adt) a.push('-f', 'ADT');
  a.push('--json');
  const pairs = [...avoid];
  for (const p of pairs) if (!/^[0-9]{1,3}\+[0-9]{1,5}$/.test(p)) throw new Error('bad key id to avoid');
  if (pairs.length) a.push('--avoid', pairs.join(','));
  a.push(canonicalZone(zone));
  return a;
}

// karidns-signzone key dnskey --keys-fd 3: the DNSKEY RDATA and the key tag of the keys on descriptor 3
export function dnskeyArgv() {
  return ['key', 'dnskey', '--keys-fd', '3'];
}

// The NSEC3PARAM metadata of a zone ("1 0 0 -": hash algorithm, flags, iterations, salt) -> { iterations, salt } for -3 / -H; null for a form
// we do not produce.  The salt is kept as the zone has it (hex or "-"), so a re-sign does not change the chain.  Iterations is a 16-bit field
// (RFC 5155 sections 3.2 and 4.2): 65536 and more is no NSEC3PARAM.
export function parseNsec3param(text) {
  const m = /^\s*1\s+[01]\s+(\d{1,5})\s+(-|(?:[0-9a-fA-F]{2}){1,255})\s*$/.exec(text ?? '');
  return m && Number(m[1]) <= 65535 ? { iterations: Number(m[1]), salt: m[2] } : null;
}

// karidns-signzone sign, with the options of dnssec-signzone 9.20 (the signer used BIND's until 0.7: the same words, the same behaviour).  -u (0.6.1): the input
// carries the signatures over the NSEC / NSEC3 chain (karidns-zone export --signer keeps them), and -u builds the chain again from the parameters given here (so a new
// salt, opt-out or NSEC <-> NSEC3 takes effect; without -u a chain with a different salt is refused) while keeping every signature that still verifies; the rows that
// come out equal are then not written again by import --signer.  mode: 'csk' (-z: the KSK-flag keys sign everything) or 'split' (-x: only the KSKs sign the DNSKEY
// RRset); anew: --no-reuse, no signature of the input is kept; nsec3: null (NSEC) or { salt, iterations, optOut }.  -i is refresh + jitter, so that the run which the scheduler places up to `jitter` before the refresh
// point re-signs the signatures that are due (scheduler.js); -R drops the signatures of keys that are gone from the zone (a retired key, still published, keeps the
// signatures it made that are good until they are due; -Q would drop them but also those of keys whose files carry no timing metadata, and signs everything again every run).
// The keys come on descriptor 3 (--keys-fd 3: keys named, as key files on the command line were).  zonemd: 'off', 'sha384' or 'sha512' (RFC 8976; G1-D3).
export function signzoneArgv({ zone, dir, inFile, outFile, validity, refresh, jitter, verify, mode, nsec3, zonemd = 'off', anew = false }) {
  for (const n of [validity, refresh, jitter]) if (!Number.isInteger(n) || n < 0) throw new Error('bad signature timing');
  const a = ['sign', '-q', '-o', canonicalZone(zone), '-f', outFile, '-O', 'full', '-K', dir, '-d', dir,
    '-e', `now+${validity}`, '-i', String(refresh + jitter), '-j', String(jitter), '-N', 'increment', '-R', '-u'];
  if (nsec3) {
    if (!/^(-|([0-9a-fA-F]{2}){1,255})$/.test(nsec3.salt) || !Number.isInteger(nsec3.iterations) || nsec3.iterations < 0 || nsec3.iterations > 65535) throw new Error('bad NSEC3 parameters');
    a.push('-3', nsec3.salt, '-H', String(nsec3.iterations));
    if (nsec3.optOut) a.push('-A');
  }
  if (!verify) a.push('-P');
  if (mode === 'csk') a.push('-z');
  else if (mode === 'split') a.push('-x');
  else throw new Error(`unknown signing mode ${mode}`);
  if (anew) a.push('--no-reuse');
  if (zonemd === 'sha384' || zonemd === 'sha512') a.push('--zonemd', zonemd);
  else if (zonemd !== 'off') throw new Error(`unknown zonemd ${zonemd}`);
  a.push('--keys-fd', '3', inFile);
  return a;
}
