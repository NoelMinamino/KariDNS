import test from 'node:test';
import assert from 'node:assert/strict';
import { tools, dbArgs, exportArgv, importArgv, checkArgv, reloadArgv, keygenArgv, dnskeyArgv, parseNsec3param, signzoneArgv } from '../lib/argv.js';

const PG = { database: 'pg', 'conninfo-file': '/etc/ks.conninfo', schema: 'karidns', 'karidns-signzone': '/usr/local/bin/karidns-signzone', 'karidns-zone': '/usr/local/bin/karidns-zone', karicheck: '/usr/local/bin/karicheck', karictl: '/usr/local/bin/karictl' };
const SQ = { database: 'sqlite3', 'sqlite-file': '/var/db/p.sqlite3', 'karictl-config': '/etc/ks-karictl.conf' };

test('tool paths: karidns-signzone, no BIND tool (0.8)', () => {
  assert.deepEqual(tools(PG), {
    signzone: '/usr/local/bin/karidns-signzone', zone: '/usr/local/bin/karidns-zone', karicheck: '/usr/local/bin/karicheck', karictl: '/usr/local/bin/karictl',
  });
});

test('karidns-zone: the signer reads no server configuration, only its own database settings', () => {
  assert.deepEqual(dbArgs(PG), ['--no-config', '--conninfo-file', '/etc/ks.conninfo', '--schema', 'karidns']);
  assert.deepEqual(dbArgs({ ...PG, schema: undefined }), ['--no-config', '--conninfo-file', '/etc/ks.conninfo']);
  assert.deepEqual(dbArgs(SQ), ['--no-config', '--sqlite3', '/var/db/p.sqlite3']);
  assert.deepEqual(exportArgv(SQ, 'Example.Test.', '/w/x/export.zone'), ['export', '--signer', '--no-config', '--sqlite3', '/var/db/p.sqlite3', 'example.test', '/w/x/export.zone']);
  assert.deepEqual(checkArgv('example.test', '/w/out.zone'), ['zone', 'example.test', '/w/out.zone']);
});

test('import --signer: the reload is not asked for here (pipeline.js reloadZone())', () => {
  assert.deepEqual(importArgv(PG, 'example.test', '/w/out.zone'),
    ['import', '--signer', '--json', '--no-config', '--conninfo-file', '/etc/ks.conninfo', '--schema', 'karidns', 'example.test', '/w/out.zone']);
  assert.deepEqual(importArgv(SQ, 'example.test', '/w/out.zone'),
    ['import', '--signer', '--json', '--no-config', '--sqlite3', '/var/db/p.sqlite3', 'example.test', '/w/out.zone']);
});

test('karictl reload with the restricted key', () => {
  assert.deepEqual(reloadArgv(SQ, 'example.test'), ['-c', '/etc/ks-karictl.conf', 'reload', 'example.test']);
  assert.deepEqual(reloadArgv({ ...SQ, 'karictl-socket': '/var/run/c.sock' }, 'example.test'), ['-c', '/etc/ks-karictl.conf', '-s', '/var/run/c.sock', 'reload', 'example.test']);
});

test('every builder refuses a zone name that is not plain', () => {
  for (const f of [() => exportArgv(SQ, '-x', '/o'), () => importArgv(SQ, '../x', '/o'), () => checkArgv('a b', '/o'), () => reloadArgv(SQ, 'a;b'),
    () => keygenArgv({ zone: '--help', algorithm: 13, ksk: false })]) assert.throws(f, /zone name/);
});

test('karidns-signzone keygen: JSON, no files; the key tags to avoid', () => {
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 13, ksk: true }), ['keygen', '-a', '13', '-f', 'KSK', '--json', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 8, bits: 2048, ksk: false, avoid: ['8+1234', '13+7'] }),
    ['keygen', '-a', '8', '-b', '2048', '--json', '--avoid', '8+1234,13+7', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 16, bits: null, ksk: false }), ['keygen', '-a', '16', '--json', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 13, ksk: true, adt: true }), ['keygen', '-a', '13', '-f', 'KSK', '-f', 'ADT', '--json', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 13, ksk: false, adt: true }), ['keygen', '-a', '13', '-f', 'ADT', '--json', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 18, ksk: true, avoid: new Set(['18+59829']) }), ['keygen', '-a', '18', '-f', 'KSK', '--json', '--avoid', '18+59829', 'example.test']);
  assert.deepEqual(keygenArgv({ zone: 'example.test', algorithm: 10, bits: 4096, ksk: false }), ['keygen', '-a', '10', '-b', '4096', '--json', 'example.test']);
  // G1-D6: 2048 to 4096 bits for new RSA keys
  for (const bits of [512, 1024, 2047, 4097, 8192, 2048.5]) assert.throws(() => keygenArgv({ zone: 'example.test', algorithm: 8, bits, ksk: false }), /2048 to 4096/);
  assert.throws(() => keygenArgv({ zone: 'example.test', algorithm: 13, bits: 2048, ksk: false }), /RSA algorithms/);
  for (const alg of [5, 7, 12, 17, 19, 23]) assert.throws(() => keygenArgv({ zone: 'example.test', algorithm: alg, ksk: false }), /not supported/);
  assert.throws(() => keygenArgv({ zone: 'example.test', algorithm: 13, ksk: false, avoid: ['13+1,2'] }), /key id/);
  assert.throws(() => keygenArgv({ zone: 'example.test', algorithm: 13, ksk: false, avoid: ['--help'] }), /key id/);
});

test('karidns-signzone key dnskey reads the keys from descriptor 3', () => {
  assert.deepEqual(dnskeyArgv(), ['key', 'dnskey', '--keys-fd', '3']);
});

test('NSEC3PARAM metadata', () => {
  assert.deepEqual(parseNsec3param('1 0 0 -'), { iterations: 0, salt: '-' });
  assert.deepEqual(parseNsec3param('1 1 5 ABcd'), { iterations: 5, salt: 'ABcd' });
  // 0.7 (external audit F-69): iterations is 16 bits (RFC 5155 sections 3.2 and 4.2)
  assert.deepEqual(parseNsec3param('1 0 65535 -'), { iterations: 65535, salt: '-' });
  assert.equal(parseNsec3param('1 0 65536 -'), null);
  assert.equal(parseNsec3param('1 0 99999 -'), null);
  assert.equal(parseNsec3param('2 0 0 -'), null);
  assert.equal(parseNsec3param('1 0 0'), null);
  assert.equal(parseNsec3param('1 0 0 xyz'), null);
  assert.equal(parseNsec3param('1 0 0 abc'), null);
  assert.equal(parseNsec3param(null), null);
});

const SIGN = { zone: 'example.test', dir: '/w/z', inFile: '/w/z/in.zone', outFile: '/w/z/out.zone', validity: 1209600, refresh: 302400, jitter: 86400, verify: true, mode: 'csk', nsec3: null };

test('karidns-signzone sign: NSEC, one CSK, with the default settings; the keys on descriptor 3', () => {
  assert.deepEqual(signzoneArgv(SIGN), [
    'sign', '-q', '-o', 'example.test', '-f', '/w/z/out.zone', '-O', 'full', '-K', '/w/z', '-d', '/w/z',
    '-e', 'now+1209600', '-i', '388800', '-j', '86400', '-N', 'increment', '-R', '-u', '-z',
    '--keys-fd', '3', '/w/z/in.zone']);
});

test('karidns-signzone sign: ZONEMD when the zone asks for it (RFC 8976; G1-D3: off by default)', () => {
  assert.ok(!signzoneArgv(SIGN).includes('--zonemd'));
  assert.ok(!signzoneArgv({ ...SIGN, zonemd: 'off' }).includes('--zonemd'));
  const a = signzoneArgv({ ...SIGN, zonemd: 'sha384' });
  assert.deepEqual(a.slice(a.indexOf('--zonemd'), a.indexOf('--zonemd') + 2), ['--zonemd', 'sha384']);
  assert.deepEqual(a.slice(-3), ['--keys-fd', '3', '/w/z/in.zone']);
  const b = signzoneArgv({ ...SIGN, zonemd: 'sha512' });
  assert.equal(b[b.indexOf('--zonemd') + 1], 'sha512');
  assert.throws(() => signzoneArgv({ ...SIGN, zonemd: 'sha1' }), /unknown zonemd/);
});

test('karidns-signzone sign: -i is refresh plus jitter (so the run placed before the refresh point re-signs what is due)', () => {
  const a = signzoneArgv({ ...SIGN, refresh: 100, jitter: 20 });
  assert.equal(a[a.indexOf('-i') + 1], '120');
  assert.equal(a[a.indexOf('-j') + 1], '20');
});

test('karidns-signzone sign: NSEC3 without salt and with 0 iterations (RFC 9276), opt-out, no verification, KSK + ZSK', () => {
  const a = signzoneArgv({ ...SIGN, nsec3: { salt: '-', iterations: 0, optOut: false }, mode: 'split' });
  assert.ok(!a.includes('--no-reuse'));
  assert.ok(signzoneArgv({ ...SIGN, nsec3: null, mode: 'split', anew: true }).includes('--no-reuse'));
  assert.deepEqual(a.slice(a.indexOf('-3'), a.indexOf('-3') + 4), ['-3', '-', '-H', '0']);
  assert.ok(!a.includes('-A') && !a.includes('-P') && a.includes('-x') && !a.includes('-z'));
  assert.deepEqual(a.slice(-3), ['--keys-fd', '3', '/w/z/in.zone']);
  const b = signzoneArgv({ ...SIGN, nsec3: { salt: 'aabb', iterations: 3, optOut: true }, verify: false });
  assert.ok(b.includes('-A') && b.includes('-P'));
  assert.deepEqual(b.slice(b.indexOf('-3'), b.indexOf('-3') + 4), ['-3', 'aabb', '-H', '3']);
});

test('karidns-signzone sign: values that do not fit are refused before they reach an argv', () => {
  assert.throws(() => signzoneArgv({ ...SIGN, validity: -1 }), /timing/);
  assert.throws(() => signzoneArgv({ ...SIGN, refresh: 1.5 }), /timing/);
  assert.throws(() => signzoneArgv({ ...SIGN, nsec3: { salt: 'zz', iterations: 0 } }), /NSEC3/);
  assert.throws(() => signzoneArgv({ ...SIGN, nsec3: { salt: '-', iterations: 70000 } }), /NSEC3/);
  assert.throws(() => signzoneArgv({ ...SIGN, nsec3: { salt: '-', iterations: -1 } }), /NSEC3/);
  assert.throws(() => signzoneArgv({ ...SIGN, mode: 'both' }), /signing mode/);
  assert.throws(() => signzoneArgv({ ...SIGN, zone: 'a b' }), /zone name/);
});
