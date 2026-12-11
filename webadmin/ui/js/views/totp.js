// S2: TOTP enrolment (planning 3, 5.3).  POST /auth/totp {enroll} gives the secret and the otpauth:// URI; the QR code is drawn here by our own encoder (the secret
// goes to no other site), the text form of the key is hidden until the user asks, and after the confirmation every element that held the secret is removed and the
// variables are cleared.  The URI itself is never put in the page as text.  Enrolment and confirmation ask for the password again (R4-3, review of 2026-12-11): it is
// asked for first, kept in the memory of this screen until the confirmation (both requests carry it) and cleared with the secret; an account without a password needs a
// recent sign-in instead, and is offered to sign in again when the service answers `reauth-required`.

import { h, link, fill } from '../dom.js';
import { encodeBest, qrSvg } from '../qr.js';
import { field, message, problemNodes, busy } from '../widgets.js';
import { signInAgain } from './account.js';

// "ABCD EFGH ..." for typing it into an app by hand
const groups = (secret) => secret.replace(/(.{4})/g, '$1 ').trim();

// -> { node, focus() }.  forced: the session cannot do anything else until TOTP is on (the sign-in said enrollment_required)
export function totpView(ctx, { forced = false } = {}) {
  const { api, i18n, session, router } = ctx;
  const t = i18n.t;
  const root = h('section', { class: 'card narrow', 'aria-labelledby': 'totp-title' });
  const error = message('error');
  let secret = null;
  let uri = null;
  let password = null;                                    // R4-3: what the person typed in the first step, for enroll and confirm; cleared with the secret
  let alive = true;                                       // false once the screen is left: an answer that comes later writes nothing (the secret above all)
  const withPassword = session.state.me?.session?.reauth === 'password';
  const proof = () => (password !== null ? { password } : {});

  function wipe() {
    secret = null;
    uri = null;
    password = null;
    fill(root);
  }

  function failed(e, retry) {
    password = null;
    fill(root, h('h1', { id: 'totp-title' }, t('totp.title')),
      e.code === 'reauth-required' ? h('p', { class: 'msg error', role: 'alert' }, ...signInAgain(ctx, e)) : h('p', { class: 'msg error', role: 'alert' }, ...problemNodes(i18n, e)),
      e.code === 'totp-enabled' ? h('p', null, link(router.href('account'), null, t('totp.to-account'))) : e.code === 'reauth-required' ? null : h('button', { type: 'button', on: { click: retry } }, t('common.try-again')));
  }

  // the first step of an account with a password: the password again (R4-3).  wrong: the answer of a try that was refused for it
  function ask(wrong = null) {
    const pw = field({ label: t('account.pw-current'), type: 'password', name: 'password', autocomplete: 'current-password', required: true, maxlength: 1024 });
    const go = h('button', { type: 'submit', class: 'primary' }, t('common.continue'));
    const form = h('form', { class: 'stack', novalidate: true }, pw.node, error.node, h('div', { class: 'actions' }, go,
      forced ? null : link(router.href('account'), { class: 'button' }, t('common.cancel'))));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      error.set(null);
      pw.setError(null);
      if (!pw.input.value) { pw.setError(t('account.pw-need-current')); pw.focus(); return; }
      password = pw.input.value;
      pw.input.value = '';
      busy(go, start);
    });
    fill(root, h('h1', { id: 'totp-title' }, t('totp.title')), forced ? h('p', { class: 'notice' }, t('totp.required')) : null, h('p', null, t('totp.password-text')), form);
    if (wrong) pw.setError(i18n.errorText(wrong));
    pw.focus();
  }
  const begin = () => (withPassword ? ask() : start());

  // The session was replaced by the confirmation (the answer has the new CSRF token): this tab takes it even when the screen was left meanwhile.  When the new session
  // cannot be read (GET /auth/me fails) the screen says so and offers to try again: TOTP is on already, and a blank card would leave the person with nothing.
  async function finish(done, titleKey = 'totp.title', doneKey = 'totp.done') {
    try {
      await session.replaced(done);
    } catch (e) {
      if (!alive) return;
      fill(root, h('h1', { id: 'totp-title' }, t(titleKey)), h('p', { class: 'msg error', role: 'alert' }, ...problemNodes(i18n, e)),
        h('button', { type: 'button', on: { click: () => finish(done, titleKey, doneKey) } }, t('common.try-again')));
      return;
    }
    ctx.announce(t(doneKey));
    if (!alive) return;
    fill(root, h('h1', { id: 'totp-title' }, t(titleKey)), h('p', { class: 'msg', role: 'status' }, t(doneKey)),
      link(router.href('home'), { class: 'button primary' }, t('common.continue')));
  }

  function show(r) {
    secret = r.secret;
    uri = r.uri;
    let qr = null;
    try { qr = encodeBest(uri); } catch (e) { if (!(e instanceof RangeError)) throw e; }
    const keyText = h('p', { class: 'key', hidden: true }, h('code', { 'aria-label': t('totp.key-label') }, groups(secret)));
    const toggle = h('button', { type: 'button', 'aria-expanded': 'false', on: { click: () => {
      keyText.hidden = !keyText.hidden;
      toggle.textContent = keyText.hidden ? t('totp.show-key') : t('totp.hide-key');
      toggle.setAttribute('aria-expanded', String(!keyText.hidden));
    } } }, t('totp.show-key'));
    if (!qr) { keyText.hidden = false; toggle.hidden = true; }
    const code = field({ label: t('totp.code'), name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, required: true, hint: t('totp.code-hint') });
    const confirm = h('button', { type: 'submit', class: 'primary' }, t('totp.confirm'));
    const form = h('form', { class: 'stack', novalidate: true }, code.node, error.node, h('div', { class: 'actions' }, confirm,
      forced ? null : link(router.href('account'), { class: 'button' }, t('common.cancel'))));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      error.set(null);
      code.setError(null);
      const c = code.input.value.trim();
      if (!/^\d{6}$/.test(c)) { code.setError(t('totp.bad-code')); code.focus(); return; }
      busy(confirm, async () => {
        let done;
        try {
          done = await api.post('/auth/totp', { action: 'confirm', code: c, ...proof() });
        } catch (e) {
          if (!alive) return;
          // (the password is no longer the one typed, or the session is too old: the enrolment starts again from the first step)
          if (e.code === 'no-enrolment' || e.code === 'wrong-password' || e.code === 'reauth-required') { wipe(); failed(e, begin); return; }
          error.setNodes(...problemNodes(i18n, e));
          code.focus();
          return;
        }
        wipe();
        await finish(done);
      });
    });
    fill(root,
      h('h1', { id: 'totp-title' }, t('totp.title')),
      forced ? h('p', { class: 'notice' }, t('totp.required')) : null,
      h('ol', { class: 'steps' },
        h('li', null, h('p', null, t('totp.step-scan')), qr ? qrSvg(qr, t('totp.qr-label')) : h('p', { class: 'notice' }, t('totp.no-qr')), h('p', null, toggle), keyText),
        h('li', null, h('p', null, t('totp.step-confirm')), form)),
      h('p', { class: 'hint' }, t('totp.once')));
    code.focus();
  }

  async function start() {
    if (!withPassword) fill(root, h('h1', { id: 'totp-title' }, t('totp.title')), h('p', { role: 'status' }, t('common.loading')));
    try {
      const r = await api.post('/auth/totp', { action: 'enroll', ...proof() });
      if (!alive) return;                                 // (left meanwhile: the secret is not put on the page, which is gone)
      show(r);
    } catch (e) {
      if (!alive) return;
      if (e.code === 'wrong-password') { password = null; ask(e); return; }
      failed(e, begin);
    }
  }

  // A session made by a sign-in with an identity provider, for a person whose TOTP is on: nothing to set up, the code is all that is asked (POST /auth/totp {verify}).
  function verify() {
    const code = field({ label: t('totp.code'), name: 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, required: true, hint: t('totp.code-hint') });
    const go = h('button', { type: 'submit', class: 'primary' }, t('totp.verify'));
    const form = h('form', { class: 'stack', novalidate: true }, code.node, error.node, h('div', { class: 'actions' }, go));
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      error.set(null);
      code.setError(null);
      const c = code.input.value.trim();
      if (!/^\d{6}$/.test(c)) { code.setError(t('totp.bad-code')); code.focus(); return; }
      busy(go, async () => {
        let done;
        try {
          done = await api.post('/auth/totp', { action: 'verify', code: c });
        } catch (e) {
          if (!alive) return;
          error.setNodes(...problemNodes(i18n, e));
          code.input.value = '';
          code.focus();
          return;
        }
        await finish(done, 'totp.verify-title', 'totp.verify-done');
      });
    });
    fill(root, h('h1', { id: 'totp-title' }, t('totp.verify-title')), h('p', { class: 'notice' }, t('totp.verify-text')), form);
    code.focus();
  }

  if (session.state.me?.session?.totp_step === 'verify') verify(); else begin();
  return { node: root, dispose() { alive = false; wipe(); } };
}
