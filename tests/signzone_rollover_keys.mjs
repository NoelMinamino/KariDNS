// tests/signzone_rollover_keys.mjs - what karidns-signer does between the export and karidns-signzone sign, for tests/run_signzone_rollover_test.sh: the signer's own functions
// (signer/lib/pipeline.js) make the input and choose the keys and the mode.
//   node signzone_rollover_keys.mjs PIPELINE.JS EXPORT INPUT NOW KEY...     KEY: FILE-STEM,FLAGS,ALGORITHM,TAG,ACTIVE(1|0),DNSKEY-RDATA
// prints the mode options, then each key as the signer gives it to karidns-signzone sign: STEM,1 (it signs) or STEM,0 (it is published only).
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
const [lib, src, dst, now, ...words] = process.argv.slice(2);
const p = await import(pathToFileURL(lib));
const keys = words.map((w) => {
  const [stem, flags, algorithm, tag, active, rdata] = w.split(',');
  return { stem, flags: Number(flags), algorithm: Number(algorithm), tag: Number(tag), active: active === '1', published: true, dnskey: `example.com. IN DNSKEY ${rdata}\n` };
});
const was = await p.prepareInput(src, dst, keys.map((k) => k.dnskey));
const { signers } = p.signingKeys(keys, was);
// The server of this test serves each version as soon as it is signed: from the newest signature of the DNSKEY RRset (its inception is an hour before the signing) plus the TTL on no cache has
// an older DNSKEY RRset.  (In the signer: signer/lib/served.js, which asks the servers.)
let cached = 0;
for (const m of fs.readFileSync(src, 'latin1').matchAll(/^@\s.*\sRRSIG\s+DNSKEY\s+\d+\s+\d+\s+(\d+)\s+\d+\s+(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)\s/gm))
  cached = Math.max(cached, Date.UTC(m[2], m[3] - 1, m[4], m[5], m[6], m[7]) / 1000 + 3600 + Number(m[1]));
if (was.DNSKEY.size > 0 && cached === 0) throw new Error('the signatures of the DNSKEY RRset were not found in the export');
const { mode, anew } = p.signingPlan(signers, was, Number(now), cached);
console.log(`${mode === 'csk' ? '-z' : '-x'}${anew ? ' --no-reuse' : ''}`);
console.log(keys.map((k) => `${k.stem},${signers.includes(k) ? 1 : 0}`).join(' '));
