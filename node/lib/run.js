// Child processes: spawn(file, argv) only, never a shell; a fixed environment; a timeout; a cap on the output.  The tools we run
// (karidns-signzone, karidns-zone, karicheck, karictl) take every value as an argv word, so nothing here quotes or interprets anything.

import { spawn } from 'node:child_process';

export const ENV = Object.freeze({
  PATH: '/usr/bin:/bin:/usr/local/bin',
  LANG: 'C',
  LC_ALL: 'C',
  TZ: 'UTC',
});

// The environment of a child: the fixed one plus HOME (libpq reads ~/.pgpass, the tools their defaults) and LLVM_PROFILE_FILE (only a
// coverage build of karidns-zone / karicheck reads it: `make coverage` collects their profiles from the file it names).
export function childEnv(home = process.env.HOME, profile = process.env.LLVM_PROFILE_FILE) {
  const env = home ? { ...ENV, HOME: home } : { ...ENV };
  if (profile) env.LLVM_PROFILE_FILE = profile;
  return env;
}

// -> Promise<{ code, signal, stdout, stderr, truncated, timedOut, aborted, spawnError }>; never rejects.  The output is kept up to maxOutput octets per stream;
// a child that writes more is killed (truncated: true).  After timeoutMs the child gets SIGKILL (timedOut: true).
// signal (an AbortSignal): the child gets SIGKILL when it is aborted (aborted: true), and is not started when it is aborted already; the promise waits for the end of the
// child all the same, so whoever counts the children counts those that live.  input (a string or a Buffer) is written to the
// child's standard input, which is then closed; without it the child has no standard input.  fd3 (a string or a Buffer) is written the same way to a pipe that is the
// child's descriptor 3 (karidns-signzone --keys-fd 3: the private keys go to the child through it, never through its argv, its environment or a file).  fd4 (beside fd3): what the
// child writes to its descriptor 4 comes back as res.fd4, at most FD4_MAX octets of it (karidns-ctrl --profile-out-fd 4).
const FD4_MAX = 65536;
const ignored = () => {};
export function runChild(file, argv, { cwd, timeoutMs = 60000, maxOutput = 1 << 20, spawnFn = spawn, env = childEnv(), input, fd3, fd4 = false, signal } = {}) {
  return new Promise((resolve) => {
    const res = { code: null, signal: null, stdout: '', stderr: '', truncated: false, timedOut: false, aborted: false, spawnError: null };
    let child;
    if (signal?.aborted) {
      res.aborted = true;
      resolve(res);
      return;
    }
    try {
      child = spawnFn(file, argv, { cwd, env, shell: false, stdio: [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe', ...(fd3 === undefined && !fd4 ? [] : [fd3 === undefined ? 'ignore' : 'pipe']), ...(fd4 ? ['pipe'] : [])], windowsHide: true });
    } catch (e) {
      res.spawnError = e.message;
      resolve(res);
      return;
    }
    if (input !== undefined) {
      child.stdin.on('error', ignored);                  // the child may exit without reading it all (EPIPE): its status says what happened
      child.stdin.end(input);
    }
    if (fd3 !== undefined) {
      child.stdio[3].on('error', ignored);              // (EPIPE as above)
      child.stdio[3].end(fd3);
    }
    const out = [[], [], []];
    const size = [0, 0, 0];
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      res.stdout = Buffer.concat(out[0]).toString('utf8');
      res.stderr = Buffer.concat(out[1]).toString('utf8');
      if (fd4) res.fd4 = Buffer.concat(out[2]).toString('utf8');
      resolve(res);
    };
    const timer = setTimeout(() => {
      res.timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    timer.unref?.();
    const onAbort = () => {
      res.aborted = true;
      child.kill('SIGKILL');
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    const collect = (i) => (chunk) => {
      const room = maxOutput - size[i];
      if (room > 0) {
        const part = chunk.length > room ? chunk.subarray(0, room) : chunk;
        out[i].push(part);
        size[i] += part.length;
      }
      if (chunk.length > room && !res.truncated) {
        res.truncated = true;
        child.kill('SIGKILL');
      }
    };
    child.stdout.on('data', collect(0));
    child.stderr.on('data', collect(1));
    if (fd4) {
      child.stdio[4].on('error', ignored);
      child.stdio[4].on('data', (chunk) => { out[2].push(chunk.subarray(0, FD4_MAX - size[2])); size[2] = Math.min(FD4_MAX, size[2] + chunk.length); });
    }
    child.on('error', (e) => {
      res.spawnError = e.message;
      finish();
    });
    child.on('close', (code, sig) => {
      res.code = code;
      res.signal = sig;
      finish();
    });
  });
}

// a message of a tool's standard error for the log and the state table: control characters and anything past 1 KB removed
export function clip(text, max = 1024) {
  const s = String(text).replace(/[\0-\x08\x0b-\x1f\x7f]/g, '?').trim();
  return s.length > max ? `${s.slice(0, max)}...` : s;
}
