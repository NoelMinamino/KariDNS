// Two small limits of the write side: a bounded pool for the child processes, and a lock per zone so that the change sets of one zone go one
// after the other (the generation of the database covers other writers; this keeps our own requests from conflicting with each other).

import { ApiError } from './errors.js';

const busy = (detail) => new ApiError(503, 'busy', detail, { headers: { 'Retry-After': '2' } });

// At most `limit` jobs run at once; up to `queue` more wait; beyond that: 503 (the work is I/O and child processes, a burst must not pile them up).
// Two lines (0.8, lib/fleet.js): the urgent jobs go first, and `reserve` of the places are kept for them, so that they never wait for a crowd of ordinary ones.
export class Pool {
  constructor({ limit, queue = 64, reserve = 0 }) {
    Object.assign(this, { limit, queue, reserve });
    this.active = 0;
    this.waiting = [];                             // the ordinary jobs
    this.urgent = [];
  }

  // gives the free places to those who wait
  #next() {
    for (const [line, places] of [[this.urgent, this.limit], [this.waiting, this.limit - this.reserve]]) {
      while (line.length && this.active < places) {
        this.active++;
        line.shift()();
      }
    }
  }

  // signal: a job that still waits when it is aborted leaves the line and never runs; the caller gets signal.reason.  A job that runs is its own business.
  async run(fn, { urgent = false, signal } = {}) {
    signal?.throwIfAborted();
    const line = urgent ? this.urgent : this.waiting;
    if (this.active >= this.limit - (urgent ? 0 : this.reserve) && line.length >= this.queue) throw busy('too many requests are waiting for the tools, try again');
    await new Promise((resolve, reject) => {
      const start = () => { signal?.removeEventListener('abort', leave); resolve(); };
      const leave = () => { line.splice(line.indexOf(start), 1); reject(signal.reason); };
      signal?.addEventListener('abort', leave, { once: true });
      line.push(start);
      this.#next();
    });
    try {
      return await fn();
    } finally {
      this.active--;
      this.#next();
    }
  }
}

// One holder per key at a time, in the order of the requests; at most `waiters` wait for a key (a zone with a long queue answers 503 to the rest).
export class KeyedLock {
  constructor({ waiters = 16 } = {}) {
    this.waiters = waiters;
    this.tails = new Map();
    this.counts = new Map();
  }

  // -> release()
  async acquire(key) {
    const n = this.counts.get(key) ?? 0;
    if (n > this.waiters) throw busy('this zone has many changes waiting, try again');
    this.counts.set(key, n + 1);
    const prev = this.tails.get(key) ?? Promise.resolve();
    let release;
    const mine = new Promise((resolve) => { release = resolve; });
    const tail = prev.then(() => mine);
    this.tails.set(key, tail);
    await prev;
    return () => {
      const left = this.counts.get(key) - 1;
      if (left === 0) {
        this.counts.delete(key);
        this.tails.delete(key);
      } else {
        this.counts.set(key, left);
      }
      release();
    };
  }
}
