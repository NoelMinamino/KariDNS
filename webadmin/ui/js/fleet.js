// fleet.js: the browser's side of the stateless mode (docs/karidns-api.md, "STATELESS MODE").  The service keeps nothing, so this browser keeps the two sealed texts, the list
// of servers and the operator file, in IndexedDB; it cannot read either.  A list goes to another browser as a *.karidns-fleet file.  While the page is open the state of the
// servers comes as server-sent events, or by asking again where a proxy does not let a stream through.

import { ApiProblem } from './api.js';

const DB = 'karidns-fleet';
const TABLE = 'sealed';

const done = (request) => new Promise((resolve, reject) => {
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});

// the store: get(name) -> the text or null, put(name, text), del(name).  names: 'servers', 'operator'
export function createStore(indexedDB) {
  let db = null;
  const table = async (mode) => {
    db ??= (() => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(TABLE);
      return done(r);
    })();
    try {
      return (await db).transaction(TABLE, mode).objectStore(TABLE);
    } catch (e) {
      db = null;                                                       // (the next use opens it again)
      throw e;
    }
  };
  return {
    get: async (name) => (await done((await table('readonly')).get(name))) ?? null,
    put: async (name, text) => { await done((await table('readwrite')).put(text, name)); },
    del: async (name) => { await done((await table('readwrite')).delete(name)); },
  };
}

// The events of a text/event-stream body: calls onEvent(name, data) for each; resolves when the stream ends.
export async function readEvents(body, onEvent) {
  const reader = body.pipeThrough(new TextDecoderStream()).getReader();
  let rest = '';
  for (;;) {
    const { value, done: over } = await reader.read();
    if (over) return;
    const blocks = (rest + value).split('\n\n');
    rest = blocks.pop();
    for (const b of blocks) {
      const f = Object.fromEntries(b.split('\n').filter((l) => /^[a-z]+: /.test(l)).map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 2)]));
      if (f.event) onEvent(f.event, JSON.parse(f.data ?? 'null'));
    }
  }
}

// api: createApi(); store: createStore(); timers, interval (seconds)
export function createFleet({ api, store, timers, interval = 15 }) {
  let sealed = null;
  const keep = async (r) => {
    sealed = r.sealed;
    await store.put('servers', sealed);
    return r.servers;
  };
  return {
    has: () => sealed !== null,

    // the list this browser keeps -> its servers, or null when there is none.  (Sealed again on the way when the key was changed.)
    async open() {
      const text = await store.get('servers');
      return text === null ? null : keep(await api.post('/fleet/import', { sealed: text }));
    },

    // the text of a *.karidns-fleet file replaces the list
    async importText(text) {
      let doc;
      try { doc = JSON.parse(text); } catch { throw new ApiProblem({ status: 0, code: 'seal-invalid' }); }
      return keep(await api.post('/fleet/import', doc));
    },

    exportText: async () => `${JSON.stringify(await api.post('/fleet/export', { sealed }))}\n`,

    // ops: { add: [entry], update: [entry], remove: [id] } -> the servers; the first add makes the list
    change: async (ops) => keep(await api.post('/fleet/seal', sealed === null ? { servers: ops.add } : { sealed, ...ops })),

    exec: (servers, action, zone) => api.post('/fleet/exec', { sealed, servers, action, ...(zone ? { zone } : {}) }),

    // The state of the servers until the returned function is called.  on: { status(doc), problem(ApiProblem), end() }: end: the session is over.
    watch(on) {
      const stop = new AbortController();
      const { signal } = stop;
      let timer = null;
      let over = false;
      const finish = () => { if (!over) { over = true; stop.abort(); on.end(); } };
      const poll = async () => {
        try {
          const doc = await api.post('/fleet/status', { sealed }, { quiet: true });
          if (!signal.aborted) on.status(doc);
        } catch (e) {
          if (signal.aborted) return;
          if (e.status === 401) { finish(); return; }
          on.problem(e);
        }
        if (!signal.aborted) timer = timers.setTimeout(poll, interval * 1000);
      };
      const live = async () => {
        try {
          const res = await api.open('/fleet/stream', { sealed, interval }, signal);
          if (res.status === 401) { finish(); return; }
          if (res.ok && res.body) {
            await readEvents(res.body, (name, data) => {
              if (signal.aborted) return;
              if (name === 'status') on.status(data);
              else if (name === 'problem') on.problem(new ApiProblem({ status: 0, ...data }));
              else if (name === 'end' && data.code === 'unauthenticated') finish();
            });
          }
        } catch { /* no stream: asked again below */ }
        if (!signal.aborted) await poll();
      };
      live();
      return () => { over = true; stop.abort(); timers.clearTimeout(timer); };
    },
  };
}
