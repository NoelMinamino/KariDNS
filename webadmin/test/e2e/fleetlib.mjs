// What the two tests of the stateless mode with real servers share (fleet.mjs, gui_fleet.mjs; tests/run_webadmin_fleet_test.sh made the servers a and b and the service): root at the
// terminal of `karictl remote enroll`, karictl, and the checks.

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const DIR = process.env.FLEET_DIR;
export const URL_ = process.env.FLEET_URL;
export const HAVE_DB = process.env.HAVE_DB === '1';
export const REMOTE = process.env.FLEET_REMOTE;                        // the service is on another host: the directory in which both sides leave files
export const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });
export const read = (...p) => fs.readFileSync(path.join(DIR, ...p), 'utf8');
const admin = read('admin.txt');
export const OPERATOR = /^kfs1\..*$/m.exec(admin)[0];
export const PASSWORD = /password \(shown once\): (\S+)/.exec(admin)[1];
export const addressOf = (server) => read(server, 'addr').trim();

let bad = 0;
let count = 0;
export function check(good, name, more) {
  count += 1;
  if (!good) bad += 1;
  console.log(`  [${good ? ' OK ' : 'FAIL'}] ${name}${good || more === undefined ? '' : `: ${typeof more === 'string' ? more : JSON.stringify(more)}`.slice(0, 1500)}`);
  return good;
}
export const summary = () => { console.log(`${count} checks, ${bad} failed`); return bad ? 1 : 0; };

export async function until(fn, seconds, what) {
  for (const end = Date.now() + seconds * 1000; ;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`${what}: not within ${seconds} s`);
    await sleep(100);
  }
}

// karictl of one of the servers -> what it says, whatever its status
export function karictl(server, ...args) {
  try {
    return execFileSync(process.env.KARICTL, ['-c', path.join(DIR, server, 'ctl.conf'), ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return `status ${e.status}: ${e.stdout}${e.stderr}`;
  }
}

// the PID of a process below one of the servers
export function pidOf(server, name) {
  const below = (pid) => { try { return execFileSync('pgrep', ['-P', String(pid)], { encoding: 'utf8' }).split('\n').filter(Boolean); } catch { return []; } };
  const todo = [read(server, 'pid').trim()];
  while (todo.length) {
    const pid = todo.shift();
    if (execFileSync('ps', ['-o', 'command=', '-p', pid], { encoding: 'utf8' }).split(' ')[0].endsWith(name)) return Number(pid);
    todo.push(...below(pid));
  }
  return null;
}

// `karictl remote enroll` on a terminal of its own (script(1)) -> { code, text(), answer(line), closed: a promise }
let n = 0;
export async function terminal(server, allow = 'read,reload,reload-zone,reconfig,retransfer', name = 'webadmin') {
  n += 1;
  const file = path.join(DIR, `tty.${n}`);
  const keys = path.join(DIR, `keys.${n}`);
  execFileSync('mkfifo', [keys]);                                      // (a pipe of Node.js is a socket, which script(1) does not take)
  const p = spawn('sh', ['-c', 'k=$1; shift; exec script -q -t 0 "$@" < "$k"', 'sh', keys, file, process.env.KARICTL, '-c', path.join(DIR, server, 'ctl.conf'), 'remote', 'enroll', '--name', name, '--allow', allow], { stdio: 'ignore' });
  const keyboard = await fs.promises.open(keys, 'w');
  const closed = new Promise((r) => { p.on('close', r); });
  closed.then(() => keyboard.close());
  const text = () => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').replaceAll('\r', '') : '');
  const code = await until(() => /^ {2}([A-Z2-7 ]{71})$/m.exec(text())?.[1], 10, 'the code on the terminal').catch((e) => { throw new Error(`${e.message}: ${text()}`); });
  return { code, text, answer: (line) => keyboard.write(`${line}\n`), closed, asked: () => until(() => /Approve\? \[y\/N\]/.test(text()), 20, 'the question to root'), end: async () => { p.kill(); await closed; } };
}
