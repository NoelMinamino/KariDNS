// node:sqlite prints an ExperimentalWarning when it is imported (Node 22 to 24); that is one line of noise in every log, not information.  Shared by
// karidns-signer and karidns-webadmin (A-20).

export async function loadSqlite(importer = () => import('node:sqlite')) {
  const emit = process.emitWarning;
  process.emitWarning = (w, ...rest) => {
    const type = typeof rest[0] === 'string' ? rest[0] : rest[0]?.type;
    if (type === 'ExperimentalWarning' && /SQLite/i.test(String(w))) return;
    return emit.call(process, w, ...rest);
  };
  try {
    return await importer();
  } catch (e) {
    throw new Error(`database = sqlite3 needs node:sqlite (Node 22.13 or newer): ${e.message}`);
  } finally {
    process.emitWarning = emit;
  }
}

// ---- waiting for a lock of another connection without stopping the event loop (js-server#2 of review round 3 for the WebAdmin; the signer, review of 2026-12-11 R4-8) ----
// DatabaseSync blocks the whole process while SQLite itself waits (busy_timeout), signals and timers included.  So the connection waits a short slice only (BUSY_SLICE_MS), and
// the long wait is done here, by trying again after a timer: 5 ms, doubling to 100 ms, for busyMs at most.

// SQLITE_BUSY (the primary code of every busy variant): another connection holds a lock (karidns-zone apply holds one BEGIN IMMEDIATE for a whole zone)
export const isBusy = (e) => (typeof e?.errcode === 'number' ? (e.errcode & 0xff) === 5 : /database is locked/i.test(e?.message ?? ''));

// How long a statement waits for a lock inside SQLite itself (the event loop stands still meanwhile)
export const BUSY_SLICE_MS = 50;
const RETRY_FIRST_MS = 5;
const RETRY_MAX_MS = 100;

// attempt() -> { value } when it is done, or { busy: the error } when it met the lock (anything else it throws goes on as it is).  Tried again until busyMs have passed since the
// start, then the busy error is thrown.  sleep(ms) gives the loop back (the tests replace it); now() is the clock of the total.
export async function retryBusy(attempt, { busyMs, sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }), now = Date.now }) {
  const t0 = now();
  for (let wait = RETRY_FIRST_MS; ; wait = Math.min(wait * 2, RETRY_MAX_MS)) {
    const r = await attempt();
    if (!r.busy) return r.value;
    if (now() - t0 + wait > busyMs) throw r.busy;
    await sleep(wait);
  }
}

// fn() once, as an attempt of retryBusy(): a busy error is the answer { busy }, not a throw
export function busyOr(fn) {
  try {
    return { value: fn() };
  } catch (e) {
    if (isBusy(e)) return { busy: e };
    throw e;
  }
}
