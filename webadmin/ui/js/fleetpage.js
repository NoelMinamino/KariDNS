// fleetpage.js: the page of the stateless mode: sign in with the operator file, the servers with their state, and the actions on them.  Small on purpose: the zones are edited in
// a service with a database.

import { h, fill, saveFile, setDocument, setLang } from './dom.js';
import { createApi } from './api.js';
import { createI18n } from './i18n.js';
import { createFleet, createStore } from './fleet.js';
import { busy, checkbox, confirmButton, field, message, problemNodes, select } from './widgets.js';
import { formatTime, plain, render } from './format.js';
import en from '../i18n/en.js';
import ja from '../i18n/ja.js';

const ACTIONS = ['reload', 'reconfig', 'retransfer'];
const ENROLL = 'karictl remote enroll --name webadmin --allow read,reload,reload-zone,reconfig,retransfer';
const RESULT = {
  ok: 'fleet.r-ok', postponed: 'fleet.r-postponed', timeout: 'fleet.r-unknown', lost: 'fleet.r-unknown', 'no-answer': 'fleet.r-no-answer', 'not-started': 'fleet.r-not-started', aborted: 'fleet.r-aborted',
  'unknown-op': 'fleet.r-unsupported', denied: 'fleet.r-denied', busy: 'fleet.r-busy', failed: 'fleet.r-failed', 'not-found': 'fleet.r-not-found', 'ambiguous-view': 'fleet.r-ambiguous-view',
  'backend-down': 'fleet.r-backend-down', 'in-progress': 'fleet.r-in-progress', 'other-key': 'fleet.r-other-key',
};
// `failed` with one of these: the new configuration is in use, only what the text counts was not taken (docs/karidns-ctrl.md)
const APPLIED = new Set(['zone.load.failed', 'tls.cert.refused']);
const UNKNOWN = new Set(['timeout', 'lost']);      // the action may have been done: it is never sent again by itself
const DRIFT = { serial: 'fleet.d-serial', missing: 'fleet.d-missing' };
const DEFAULT_VIEW = '__default__';                // what a server calls the view of a configuration without views

// env: { document, fetch, indexedDB, timers, languages }
export function createFleetPage(env) {
  const { document: doc, timers } = env;
  setDocument(doc);
  const i18n = createI18n({ catalogs: { en, ja }, languages: env.languages ?? [] });
  const { t } = i18n;
  setLang(i18n.lang);
  const root = doc.getElementById('fleet');
  let who = null;                                 // the id of the person this tab shows as signed in
  const api = createApi({ fetch: env.fetch, principal: () => who });
  const store = createStore(env.indexedDB);
  const fleet = createFleet({ api, store, timers });
  const error = message('error');                  // what a person did went wrong: it stays until the next thing the person does
  const watchError = message('error');             // the state could not be asked: gone with the next answer
  const note = message();
  let unwatch = null;

  // runs work with the button disabled; what goes wrong is shown (a session that ended, or another person's in its place: the sign-in form)
  const act = (button, work) => busy(button, async () => {
    const me = who;
    error.set(null);
    note.set(null);
    try {
      await work();
    } catch (e) {
      if (me !== null && who !== me) return;                           // (whoever did this is gone: it is nobody else's to read)
      if ((e.status === 401 && e.code === 'unauthenticated') || e.otherPrincipal) await signIn();
      if (e.code === 'list-changed') await show();                     // (what the other tab saved)
      error.setNodes(...problemNodes(i18n, e), ...(e.more ? [' ', t(e.more)] : []));
    }
  });
  const button = (label, work, props) => {
    const b = h('button', { type: 'button', ...props }, label);
    b.addEventListener('click', () => act(b, work));
    return b;
  };
  const form = (label, submit, work, ...kids) => {
    const b = h('button', { type: 'submit', class: 'primary' }, submit);
    const f = h('form', { class: 'stack', novalidate: true, 'aria-label': label }, ...kids, h('div', { class: 'actions' }, b));
    f.addEventListener('submit', (ev) => { ev.preventDefault(); act(b, work); });
    return f;
  };
  const page = (...kids) => fill(root, h('section', { class: 'card stack', 'aria-labelledby': 'fleet-title' }, h('h1', { id: 'fleet-title' }, t('fleet.title')), error.node, watchError.node, note.node, ...kids));

  function endWatch() {
    unwatch?.();
    unwatch = null;
    watchError.set(null);
  }

  async function signIn() {
    endWatch();
    api.setCsrf(null);
    who = null;
    error.set(null);
    const saved = await store.get('operator').catch(() => null);
    const operator = field({ label: t('fleet.operator'), kind: 'textarea', name: 'operator', rows: 4, value: saved ?? '', hint: t('fleet.operator-hint'), required: true, spellcheck: false });
    const password = field({ label: t('login.password'), type: 'password', name: 'password', autocomplete: 'current-password', required: true, maxlength: 1024 });
    const code = field({ label: t('login.code'), name: 'totp', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, hint: t('login.code-hint') });
    page(form(t('login.title'), t('login.submit'), async () => {
      const text = operator.input.value.trim();
      const r = await api.post('/auth/login', { operator: text, password: password.input.value, totp: code.input.value.trim() || undefined }, { quiet: true });
      api.setCsrf(r.csrf);
      who = r.principal.id;
      await store.put('operator', text).catch(() => {});               // (kept for the next time only)
      await show();
    }, operator.node, password.node, code.node));
  }

  // The list this browser keeps.  One that does not open (a new sealing key, a damaged text) is no failure of the sign-in: the page says why and offers the ways out.
  async function show() {
    let list;
    try {
      list = await fleet.open();
    } catch (e) {
      if (who === null) return;                                        // (signed out meanwhile)
      if (e.status === 401 || e.otherPrincipal) { await signIn(); error.setNodes(...problemNodes(i18n, e)); return; }
      closed(e);
      return;
    }
    servers(list);
  }

  function importForm() {
    const file = field({ label: t('fleet.import'), type: 'file', name: 'file', hint: t('fleet.import-hint') });
    return form(t('fleet.import'), t('fleet.import-run'), async () => {
      const f = file.input.files?.[0];
      if (!f) { file.setError(t('fleet.need-file')); return; }
      servers(await fleet.importText(await f.text()));
    }, file.node);
  }
  const logout = () => button(t('app.logout'), async () => { await api.post('/auth/logout', {}); await signIn(); });
  const asking = (label, question, work) => confirmButton({ label, confirmLabel: question, yes: t('common.yes'), no: t('common.no'), onConfirm: () => act({ disabled: false }, work) });

  function closed(why) {
    endWatch();
    page(h('p', { class: 'notice' }, t('fleet.closed')), importForm(),
      h('div', { class: 'actions' }, button(t('common.try-again'), show), asking(t('fleet.discard'), t('fleet.discard-ask'), async () => { await fleet.discard(); servers(null); }), logout()));
    error.setNodes(...problemNodes(i18n, why));
  }

  // list: the servers of the list, or null when this browser has none yet
  function servers(list) {
    if (who === null) return;                                          // (the answer to somebody who is signed out)
    endWatch();
    const all = list ?? [];
    // (what a changed profile changes in a row is put there and nowhere else: a form that is being filled in stays as it is)
    const rows = new Map(all.map((s) => {
      const pick = checkbox({ label: s.name, name: `pick-${s.id}` });
      const state = h('td', null, t('common.loading'));
      const address = h('td');
      const remove = asking(t('fleet.remove'), t('fleet.remove-ask'), async () => servers(await fleet.change({ remove: [s.id] })));
      return [s.id, { pick, state, address, node: h('tr', null, h('th', { scope: 'row' }, pick.node), address, state, h('td', { class: 'actions-cell' }, remove)) }];
    }));
    const known = (servers) => {
      for (const s of servers) {
        const row = rows.get(s.id);
        if (!row) continue;                                            // (added in another tab)
        row.approved = s.approved;
        fill(row.address, h('code', null, render(s.endpoint)), h('p', { class: 'hint' }, t('fleet.fingerprint'), ' ', h('code', null, render(s.fingerprint))));
      }
    };
    known(all);
    const agreement = h('div', { role: 'status' });
    const results = h('div', { role: 'status' });
    const action = select({ label: t('fleet.action'), name: 'action', value: 'reload', options: ACTIONS.map((r) => ({ value: r, label: r })) });
    const zone = field({ label: t('fleet.zone'), name: 'zone', maxlength: 255, spellcheck: false, autocapitalize: 'none', hint: t('fleet.zone-hint') });
    const view = field({ label: t('fleet.view'), name: 'view', maxlength: 63, spellcheck: false, autocapitalize: 'none', hint: t('fleet.view-hint') });
    const codeText = (r) => (APPLIED.has(r.detail) ? t('fleet.r-applied') : RESULT[r.code] ? t(RESULT[r.code]) : render(r.code));
    // what a server says about itself; a part that it did not say is left out
    const stateNodes = ({ state: s, problems }) => {
      const line = (...parts) => { const p = parts.filter(Boolean); return p.length ? h('p', { class: 'hint' }, p.join('; ')) : null; };
      return [
        line(s.version && `KariDNS ${plain(s.version)}`, s.started && t('fleet.started', { time: formatTime(new Date(s.started * 1000).toISOString(), i18n.lang) })),
        line(s.zones !== null && t('fleet.zones', { n: s.zones }), s.stored !== null && t('fleet.stored', { n: s.stored }), s.database && s.database !== 'none' && t('fleet.database', { state: plain(s.database) })),
        s.alerts ? h('p', { class: 'error' }, t('fleet.alerts', { n: s.alerts, zones: s.alert_zones ?? 0 })) : null,
        s.rights && line(t('fleet.may', { rights: s.rights.map(plain).join(', ') })),
        problems.map((p) => h('p', { class: 'error' }, render(p))),
      ];
    };

    page(
      list === null ? h('p', { class: 'notice' }, t('fleet.empty')) : h('table', null, h('caption', { class: 'sr-only' }, t('fleet.title')),
        h('thead', null, h('tr', null, [t('fleet.h-server'), t('fleet.h-endpoint'), t('fleet.h-state'), t('fleet.remove')].map((x) => h('th', { scope: 'col' }, x)))), h('tbody', null, [...rows.values()].map((r) => r.node))),
      agreement,
      all.length ? form(t('fleet.action'), t('fleet.run'), async () => {
        const ids = [...rows].filter(([, r]) => r.pick.input.checked).map(([id]) => id);
        if (!ids.length) { error.set(t('fleet.pick')); return; }
        fill(results, h('p', { class: 'hint' }, t('fleet.running')));
        const r = await fleet.exec(ids, action.input.value, zone.input.value.trim(), view.input.value.trim()).catch((e) => { fill(results); throw e; });
        fill(results, h('ul', null, r.results.map((x) => h('li', null, render(x.name), ': ', codeText(x), x.message ? [' - ', render(x.message)] : null))),
          r.results.some((x) => UNKNOWN.has(x.code)) ? h('p', { class: 'msg error' }, t('fleet.unknown-hint')) : null);
        if (r.unsaved) watchError.set(t('fleet.unsaved'));
        if (r.changed) {
          try { known((await fleet.keepChanged(r.changed)) ?? []); } catch { /* the live view brings them again */ }
        }
      }, action.node, zone.node, view.node, results) : null,
      addForm(),
      importForm(),
      h('div', { class: 'actions' },
        list === null ? null : button(t('fleet.export'), async () => saveFile('servers.karidns-fleet', await fleet.exportText())),
        logout()),
    );
    if (!all.length) return;
    unwatch = fleet.watch({
      status(r) {
        watchError.set(r.unsaved ? t('fleet.unsaved') : null);
        for (const s of r.servers) {
          const row = rows.get(s.id);
          if (row) fill(row.state, s.code === 'no-answer' && !row.approved ? t('fleet.r-waiting') : codeText(s), s.ok ? stateNodes(s) : null);
        }
        const a = r.agreement;
        fill(agreement, h('p', { class: a.differing || a.missing ? 'msg error' : 'msg' }, agreementText(a)),
          a.drift.length ? h('ul', null, a.drift.map((d) => h('li', null, h('code', null, render(d.zone)), d.view && d.view !== DEFAULT_VIEW ? [' (', render(d.view), ')'] : null, ': ', d.kinds.map((k) => t(DRIFT[k])).join(', '), ' ',
            [...d.servers.map((s) => `${s.server} ${s.serial ?? t('fleet.no-serial')}`), ...d.missing_on.map((s) => `${s} -`)].join('; '), moreText(d)))) : null);
      },
      list: known,
      problem(e) { watchError.setNodes(...problemNodes(i18n, e)); },
      end() { signIn().then(() => note.set(t('reauth.title'))); },
    });
  }

  // Always how many zones were compared, and what was not: "nothing differs" is the whole truth only when every server of the list gave its whole list of zones.  And it is about
  // serials: the same serial is not said to be the same content
  function agreementText(a) {
    if (a.compared_servers < 2) return t('fleet.compare-none');
    return [
      t('fleet.compared', { n: a.compared, servers: a.compared_servers }), t(a.differing ? 'fleet.compare-differ' : 'fleet.compare-same', { n: a.differing }), a.missing ? t('fleet.compare-missing', { n: a.missing }) : null,
      a.in_memory ? t('fleet.compare-memory', { n: a.in_memory }) : null, a.not_compared ? t('fleet.compare-without', { n: a.not_compared }) : null,
      a.cut ? t('fleet.compare-cut', { n: a.cut }) : null,
    ].filter(Boolean).join(' ');
  }
  const moreText = (d) => {
    const n = d.servers_total + d.missing_total - d.servers.length - d.missing_on.length;
    return n ? [' ', t('fleet.more', { n })] : null;
  };

  // A new server: root on the server makes a code, and this host uses it.  Then root compares the fingerprint and answers; the state of the server comes with the next question.
  function addForm() {
    const f = {
      endpoint: field({ label: t('fleet.h-endpoint'), name: 'endpoint', required: true, maxlength: 64, hint: t('fleet.endpoint-hint'), spellcheck: false, autocapitalize: 'none' }),
      id: field({ label: t('fleet.id'), name: 'id', required: true, maxlength: 32, hint: t('fleet.id-hint'), spellcheck: false, autocapitalize: 'none' }),
      name: field({ label: t('fleet.name'), name: 'name', required: true, maxlength: 64 }),
      notes: field({ label: t('fleet.notes'), name: 'notes', maxlength: 512 }),
      code: field({ label: t('fleet.code'), kind: 'textarea', name: 'code', rows: 3, required: true, hint: t('fleet.code-hint'), autocomplete: 'off', spellcheck: false, autocapitalize: 'none' }),
    };
    const mine = h('p', { class: 'hint' });
    const node = h('details', null, h('summary', null, t('fleet.add')), h('p', null, t('fleet.add-run')), h('code', { class: 'pre' }, ENROLL), mine, h('p', { class: 'notice' }, t('fleet.add-first')),
      form(t('fleet.add'), t('fleet.add-submit'), async () => {
        const entry = Object.fromEntries(Object.entries(f).map(([k, x]) => [k, x.input.value.trim()]));
        f.code.input.value = '';                                       // (good for one use: it does not stay on the screen)
        const me = who;
        let made;
        let list;
        try {
          made = await fleet.enroll(entry);
          list = await fleet.change({ add: made.sealed });
        } catch (e) {
          // (the server may know this host now, and the list does not have the server.  bad-response: an answer of a proxy)
          if (made || e.status === 0 || ['internal', 'bad-response'].includes(e.code)) e.more = 'fleet.add-lost';
          else if (e.status === 400) f.code.input.value = entry.code;                         // (nothing was sent)
          throw e;
        }
        if (who !== me) return;                                        // (signed out meanwhile)
        servers(list);
        note.setNodes(t(made.approved ? 'fleet.added-approved' : 'fleet.added', { name: entry.name }), ' ', t('fleet.host-key'), ' ', h('code', { class: 'pre' }, render(made.fingerprint)), ' ', t('fleet.added-export'));
      }, Object.values(f).map((x) => x.node)), h('p', { class: 'hint' }, t('fleet.add-second')));
    node.addEventListener('toggle', async () => {
      if (!node.open || mine.textContent) return;
      try { fill(mine, t('fleet.host-key'), ' ', h('code', { class: 'pre' }, render(await fleet.key()))); } catch (e) { fill(mine, ...problemNodes(i18n, e)); }
    });
    return node;
  }

  // a session that is still good (the page was loaded again) goes on; else the form
  async function start() {
    try {
      const me = await api.get('/auth/me', { quiet: true });
      api.setCsrf(me.session.csrf);
      who = me.principal.id;
    } catch (e) {
      await signIn();
      if (e.status !== 401) error.setNodes(...problemNodes(i18n, e));
      return;
    }
    await show();
  }

  return { start };
}

// the page: start when there is one (the tests import this module without)
if (typeof window !== 'undefined' && window.document?.getElementById('fleet')) {
  createFleetPage({
    document: window.document, fetch: window.fetch.bind(window), indexedDB: window.indexedDB, languages: window.navigator.languages,
    timers: { setTimeout: window.setTimeout.bind(window), clearTimeout: window.clearTimeout.bind(window) },
  }).start();
}
