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

// The end of a transaction: only then a value is kept.  A write that went well can still be lost with its transaction (the disk is full).
const committed = (transaction) => new Promise((resolve, reject) => {
  transaction.oncomplete = () => resolve();
  transaction.onabort = () => reject(transaction.error ?? new Error('the transaction was given up'));
});

// the store: get(name) -> the text or null, put(name, text), swap(name, before, text) -> did it hold `before` (null: nothing)? Then it holds text (null: nothing) now; all in one
// transaction, so that of two tabs only one can win.  names: 'servers', 'operator'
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
    async put(name, text) {
      const t = await table('readwrite');
      const saved = committed(t.transaction);
      t.put(text, name);
      await saved;
    },
    async swap(name, before, text) {
      const t = await table('readwrite');
      const saved = committed(t.transaction);
      saved.catch(() => {});                                           // (told below, unless the reading fails first)
      if (((await done(t.get(name))) ?? null) !== before) return false;
      if (text === null) t.delete(name); else t.put(text, name);
      await saved;
      return true;
    },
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

const TRIES = 3;
const POLLS = 4;                                   // so many questions, then a stream is tried again
const ROUND = 45;                                  // seconds: the service ends a round of questions after 40, so a stream that says nothing for this and the interval is dead
const changed = () => new ApiProblem({ status: 0, code: 'list-changed' });
const notSaved = () => { throw new ApiProblem({ status: 0, code: 'not-saved' }); };

// api: createApi(); store: createStore(); timers, interval (seconds)
// Every tab of the browser works on the one list of the store.  A tab replaces only the text it has read, never what another tab has saved since.
export function createFleet({ api, store, timers, interval = 15 }) {
  let sealed = null;                               // the text of the store that this tab shows (or could not open): what it read for a change that failed is not it
  // the text `before` of the store is replaced by the one of the answer r (also by the same text: that it is still there is what counts) -> the servers, or undefined when
  // another tab was faster
  const keep = async (before, r) => {
    if (!(await store.swap('servers', before, r.sealed).catch(notSaved))) return undefined;
    sealed = r.sealed;
    return r.servers;
  };
  // makes an answer from the text of the store and keeps it; from the start when another tab saved in between
  const onLatest = async (make) => {
    for (let i = 0; i < TRIES; i++) {
      const text = await store.get('servers');
      const r = await make(text);
      if (r === null) return null;
      if (r.sealed === text) return r.servers;                         // (opened and as it was: nothing to save)
      const servers = await keep(text, r);
      if (servers) return servers;
    }
    throw changed();
  };
  // Profiles that have changed (an answer had them, sealed) go into the list as it is now -> its servers; null: there is no list any more.  The service confirms a new key of a server
  // only when the profile comes back to it, and only what was saved here comes back.
  const keepChanged = (changed) => onLatest(async (text) => {
    if (text === null) return null;
    const r = await api.post('/fleet/changes', { sealed: text, changed });
    if (r.sealed === text) sealed = text;                              // (another tab was faster: this one goes on with its list)
    return r;
  });
  return {
    has: () => sealed !== null,

    // the list this browser keeps -> its servers, or null when there is none.  (Sealed again on the way when the key was changed.)
    open: () => onLatest((text) => {
      sealed = text;
      return text === null ? null : api.post('/fleet/import', { sealed: text });
    }),

    // the list this browser keeps is thrown away: the way out when it does not open any more
    async discard() {
      if (!(await store.swap('servers', sealed, null).catch(notSaved))) throw changed();
      sealed = null;
    },

    // the text of a *.karidns-fleet file replaces the list
    async importText(text) {
      let doc;
      try { doc = JSON.parse(text); } catch { throw new ApiProblem({ status: 0, code: 'seal-invalid' }); }
      const servers = await keep(sealed, await api.post('/fleet/import', doc));
      if (!servers) throw changed();
      return servers;
    },

    exportText: async () => `${JSON.stringify(await api.post('/fleet/export', { sealed }))}\n`,

    // ops: { add: what enroll() gave, update: [entry], remove: [id] } -> the servers; the first add makes the list
    change: (ops) => onLatest((text) => {
      if (text === null && !ops.add) throw changed();                  // (another tab threw the list away)
      return api.post('/fleet/seal', { ...(text === null ? {} : { sealed: text }), ...ops });
    }),

    // { id, name, endpoint, notes, code } -> { sealed (for change({ add })), id, approved, fingerprint }
    enroll: (server) => api.post('/fleet/enroll', server),
    key: async () => (await api.get('/fleet/key')).fingerprint,
    keepChanged,

    exec: (servers, action, zone, view) => api.post('/fleet/exec', { sealed, servers, action, ...(zone ? { zone } : {}), ...(view ? { view } : {}) }),

    // The state of the servers until the returned function is called.  on: { status(doc), list(servers), problem(ApiProblem), end() }: list: profiles have changed and were saved;
    // end: the session is over.
    watch(on) {
      const stop = new AbortController();
      const { signal } = stop;
      let timer = null;
      let polls = 0;
      let over = false;
      let saving = false;                          // what has changed is on its way into the list
      const finish = () => { if (!over) { over = true; stop.abort(); on.end(); } };
      const said = async (doc) => {
        on.status(doc);
        // (a stream asks with the list it was opened with, so every round of it has the same news until they are saved: they are saved once, however long that takes)
        if (!doc.changed || saving) return;
        saving = true;
        try {
          const servers = await keepChanged(doc.changed);
          if (servers && !signal.aborted) on.list(servers);
        } catch (e) {
          // (the next round has them again.  Another tab is at it, or the session is over: the next question tells)
          if (!signal.aborted && e.code !== 'list-changed' && e.status !== 401 && !e.otherPrincipal) on.problem(e);
        } finally {
          saving = false;
        }
      };
      const poll = async () => {
        try {
          const doc = await api.post('/fleet/status', { sealed });
          if (!signal.aborted) await said(doc);
        } catch (e) {
          if (signal.aborted) return;
          if (e.status === 401 || e.otherPrincipal) { finish(); return; }
          on.problem(e);
        }
        // (now and then the stream again: it may have ended with a restart of the service, or because too many were open)
        polls += 1;
        if (!signal.aborted) timer = timers.setTimeout(polls % POLLS ? poll : live, interval * 1000);
      };
      const live = async () => {
        // (a stream can stay open and silent for ever: a proxy keeps the answer back, or the other side is gone without a word.  It is given up then, and the question asked)
        const mine = new AbortController();
        const leave = () => mine.abort();
        signal.addEventListener('abort', leave, { once: true });
        const used = sealed;                                           // (the list this stream asks with, for as long as it is open)
        const saved = () => { if (sealed !== used) leave(); };         // ... so a new one needs a new stream, once
        const heard = () => { timers.clearTimeout(timer); timer = timers.setTimeout(leave, (interval + ROUND) * 1000); };
        try {
          heard();
          const res = await api.open('/fleet/stream', { sealed, interval }, mine.signal);
          if (res.status === 401) { finish(); return; }
          if (res.ok && res.body) {
            await readEvents(res.body, (name, data) => {
              if (signal.aborted || mine.signal.aborted) return;       // (what is left of a stream that was given up)
              heard();
              if (name === 'status') said(data).then(saved, leave);
              else if (name === 'problem') on.problem(new ApiProblem({ status: 0, ...data }));
              // (`end`: the session this stream was opened with is over.  Another tab may have made a new one: the question below tells)
            });
          }
        } catch { /* no stream: asked again below */ } finally {
          timers.clearTimeout(timer);
          signal.removeEventListener('abort', leave);
        }
        if (!signal.aborted) await (sealed === used ? poll() : live());
      };
      live();
      return () => { over = true; stop.abort(); timers.clearTimeout(timer); };
    },
  };
}
