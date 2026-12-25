// tests/signzone_rollover_keys.mjs - what karidns-signer does between the export and karidns-signzone sign, for tests/run_signzone_rollover_test.sh: the signer's own functions
// (signer/lib/pipeline.js) make the input and choose the keys and the mode.
//   node signzone_rollover_keys.mjs PIPELINE.JS EXPORT INPUT NOW KEY...     KEY: FILE-STEM,FLAGS,ALGORITHM,TAG,ACTIVE(1|0),DNSKEY-RDATA
// prints the mode options, then each key as the signer gives it to karidns-signzone sign: STEM,1 (it signs) or STEM,0 (it is published only).
import { pathToFileURL } from 'node:url';
const [lib, src, dst, now, ...words] = process.argv.slice(2);
const p = await import(pathToFileURL(lib));
const keys = words.map((w) => {
  const [stem, flags, algorithm, tag, active, rdata] = w.split(',');
  return { stem, flags: Number(flags), algorithm: Number(algorithm), tag: Number(tag), active: active === '1', published: true, dnskey: `example.com. IN DNSKEY ${rdata}\n` };
});
const was = await p.prepareInput(src, dst, keys.map((k) => k.dnskey));
const { signers } = p.signingKeys(keys, was);
const { mode, anew } = p.signingPlan(signers, was, Number(now));
console.log(`${mode === 'csk' ? '-z' : '-x'}${anew ? ' --no-reuse' : ''}`);
console.log(keys.map((k) => `${k.stem},${signers.includes(k) ? 1 : 0}`).join(' '));
