import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { getEventListeners } from 'node:events';
import { runChild, childEnv, ENV, clip } from '../lib/run.js';

const NODE = process.execPath;

test('stdout, stderr and the exit status', async () => {
  const r = await runChild(NODE, ['-e', 'console.log("out"); console.error("err"); process.exit(3)']);
  assert.equal(r.code, 3);
  assert.equal(r.stdout.trim(), 'out');
  assert.equal(r.stderr.trim(), 'err');
  assert.ok(!r.timedOut && !r.truncated && !r.spawnError);
});

test('no shell: metacharacters are plain argv words', async () => {
  const words = ['a;b', '$(id)', '`id`', '*', 'x y', '', '--', '-rf', "it's", '\n'];
  const r = await runChild(NODE, ['-e', 'console.log(JSON.stringify(process.argv.slice(1)))', ...words]);
  assert.deepEqual(JSON.parse(r.stdout), words);
});

test('the environment is fixed', async () => {
  const r = await runChild(NODE, ['-e', 'console.log(JSON.stringify(process.env))'], { env: childEnv('/home/signer', '') });
  const env = JSON.parse(r.stdout);
  for (const [k, v] of Object.entries(ENV)) assert.equal(env[k], v);
  assert.equal(env.HOME, '/home/signer');
  assert.ok(!('SECRET_FROM_PARENT' in env));
  assert.ok(!('LLVM_PROFILE_FILE' in env));
  assert.deepEqual(childEnv('', ''), { ...ENV });
  assert.deepEqual(childEnv('', '/cov/cov_%c%m.profraw'), { ...ENV, LLVM_PROFILE_FILE: '/cov/cov_%c%m.profraw' });
  assert.equal(Object.isFrozen(ENV), true);
});

test('the parent environment does not leak into a child', async () => {
  process.env.SECRET_FROM_PARENT = 'x';
  try {
    const r = await runChild(NODE, ['-e', 'console.log(process.env.SECRET_FROM_PARENT ?? "unset")']);
    assert.equal(r.stdout.trim(), 'unset');
  } finally {
    delete process.env.SECRET_FROM_PARENT;
  }
});

test('a child that runs too long is killed', async () => {
  const t0 = Date.now();
  const r = await runChild(NODE, ['-e', 'setTimeout(() => {}, 60000)'], { timeoutMs: 300 });
  assert.equal(r.timedOut, true);
  assert.ok(Date.now() - t0 < 10000);
  assert.ok(r.code !== 0);
});

test('a signal kills the child, and the promise waits for its end; one that is aborted already starts nothing', async () => {
  const stop = new AbortController();
  let pid;
  const spawnFn = (...a) => { const c = spawn(...a); pid = c.pid; return c; };
  const p = runChild(NODE, ['-e', 'console.log("up"); setTimeout(() => {}, 60000)'], { signal: stop.signal, timeoutMs: 30000, spawnFn });
  setTimeout(() => stop.abort(), 300);
  const r = await p;
  assert.deepEqual([r.aborted, r.timedOut, r.code === 0], [true, false, false]);
  assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, 'the child is gone when the promise is resolved');
  const n = await runChild(NODE, ['-e', ''], { signal: stop.signal, spawnFn: () => assert.fail('started') });
  assert.deepEqual([n.aborted, n.code, n.spawnError], [true, null, null]);
  // (a signal that is never used changes nothing, and nothing stays behind on it)
  const quiet = new AbortController();
  assert.equal((await runChild(NODE, ['-e', 'process.exit(3)'], { signal: quiet.signal })).code, 3);
  assert.equal(getEventListeners(quiet.signal, 'abort').length, 0);
});

test('a child that writes too much is killed and the output is cut', async () => {
  const r = await runChild(NODE, ['-e', 'const b = Buffer.alloc(65536, 97); function w() { while (process.stdout.write(b)); process.stdout.once("drain", w); } w()'], { maxOutput: 100000, timeoutMs: 20000 });
  assert.equal(r.truncated, true);
  assert.equal(r.stdout.length, 100000);
  const e = await runChild(NODE, ['-e', 'const b = Buffer.alloc(65536, 98); function w() { while (process.stderr.write(b)); process.stderr.once("drain", w); } w()'], { maxOutput: 1000, timeoutMs: 20000 });
  assert.equal(e.truncated, true);
  assert.equal(e.stderr.length, 1000);
});

test('a program that is not there', async () => {
  const r = await runChild('/nonexistent/dnssec-signzone', ['-V']);
  assert.match(r.spawnError, /ENOENT/);
  assert.equal(r.code, null);
});

test('spawn that throws', async () => {
  const r = await runChild('x', [], { spawnFn: () => { throw new Error('EACCES'); } });
  assert.equal(r.spawnError, 'EACCES');
});

test('the working directory', async () => {
  const r = await runChild(NODE, ['-e', 'console.log(process.cwd())'], { cwd: process.platform === 'win32' ? process.env.SystemRoot : '/' });
  assert.ok(r.stdout.trim().length > 0);
});

test('clip: control characters out, 1 KB at most', () => {
  assert.equal(clip('a\u0000b\u0007c\td\ne'), 'a?b?c\td\ne');
  assert.equal(clip('x'.repeat(5000)).length, 1027);
  assert.equal(clip('x'.repeat(5000), 10), 'xxxxxxxxxx...');
  assert.equal(clip('  hi  '), 'hi');
  assert.equal(clip(null), 'null');
});

test('input goes to the standard input of the child, which is closed after it', async () => {
  const r = await runChild(NODE, ['-e', 'let s = ""; process.stdin.setEncoding("utf8"); process.stdin.on("data", (d) => { s += d; }); process.stdin.on("end", () => console.log(s.length + ":" + s.slice(0, 5)))'], { input: 'héllo world\n' });
  assert.equal(r.stdout.trim(), '12:héllo');
  const big = await runChild(NODE, ['-e', 'let n = 0; process.stdin.on("data", (d) => { n += d.length; }); process.stdin.on("end", () => console.log(n))'], { input: Buffer.alloc(3 << 20, 120) });
  assert.equal(big.stdout.trim(), String(3 << 20));
});

test('fd3 goes to the child\'s descriptor 3 (karidns-signzone --keys-fd 3), which is closed after it', async () => {
  const read3 = 'const fs = require("fs"); let s = ""; const b = Buffer.alloc(65536); let n; while ((n = fs.readSync(3, b)) > 0) s += b.subarray(0, n).toString(); console.log(s.length + ":" + s.slice(0, 5))';
  const r = await runChild(NODE, ['-e', read3], { fd3: 'héllo keys\n' });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout.trim(), '11:héllo');
  const big = await runChild(NODE, ['-e', read3], { fd3: Buffer.alloc(1 << 20, 120) });
  assert.equal(big.stdout.trim().split(':')[0], String(1 << 20));
  const both = await runChild(NODE, ['-e', `let i = ""; process.stdin.on("data", (d) => { i += d; }); process.stdin.on("end", () => { ${read3.replace('console.log(s.length + ":" + s.slice(0, 5))', 'console.log(i + "/" + s)')} })`], { input: 'in', fd3: 'three' });
  assert.equal(both.stdout.trim(), 'in/three');
  // a child that does not read it
  assert.equal((await runChild(NODE, ['-e', 'process.exit(4)'], { fd3: Buffer.alloc(8 << 20, 120) })).code, 4);
});

test('a child that does not read its input is not a problem', async () => {
  const r = await runChild(NODE, ['-e', 'process.exit(5)'], { input: Buffer.alloc(8 << 20, 120) });
  assert.equal(r.code, 5);
});

test('fd4: what the child writes to its descriptor 4 comes back, at most 64 KiB of it; also beside fd3 and when nothing is written', async () => {
  const js = (s) => ['-e', `const fs = require('node:fs'); ${s}`];
  assert.equal((await runChild(NODE, js('fs.writeSync(4, "one\\ntwo\\n"); console.log("out")'), { fd4: true })).fd4, 'one\ntwo\n');
  const both = await runChild(NODE, js('fs.writeSync(4, fs.readFileSync(3)); console.log("out")'), { fd3: 'héllo\n', fd4: true });
  assert.deepEqual([both.fd4, both.stdout], ['héllo\n', 'out\n']);
  const big = await runChild(NODE, js('for (let i = 0; i < 20; i++) fs.writeSync(4, "x".repeat(10000)); console.log("done")'), { fd4: true });
  assert.deepEqual([big.fd4.length, big.stdout, big.code], [65536, 'done\n', 0]);
  assert.equal((await runChild(NODE, js(''), { fd4: true })).fd4, '');
  assert.equal((await runChild(NODE, js(''))).fd4, undefined);
});
