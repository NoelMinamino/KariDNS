// The page of the stateless mode in Firefox, with the real karidns-ctrl and two real servers (tests/run_webadmin_fleet_gui_test.sh sets everything up and runs this).  It prints
// "  [ OK ] ..." / "  [FAIL] ..." lines, exits 1 when anything failed and 3 when no browser could be started.

import fs from 'node:fs';
import path from 'node:path';
import { overflowProblems, pageProblems } from './a11y.mjs';
import { startBrowser, retryStale } from './wd.mjs';
import { HAVE_DB, OPERATOR, PASSWORD, URL_, addressOf, check, karictl, summary, terminal } from './fleetlib.mjs';

const DIR = process.env.GUI_DIR;
const started = await startBrowser({ driver: process.env.GUI_GECKODRIVER, firefox: process.env.GUI_FIREFOX, dir: DIR, port: Number(process.env.GUI_DRIVER_PORT) }).catch((e) => {
  console.log(`  [SKIP] the browser did not start: ${e.message}`);
  process.exit(3);
});
const b = started.browser;
fs.mkdirSync(path.join(DIR, 'shots'), { recursive: true });
const SHOTS = process.env.GUI_SHOTS;
const shot = async (name) => { if (SHOTS) await b.screenshot(path.join(SHOTS, `${name}.png`)); };
const text = () => b.exec(() => document.getElementById('fleet').innerText);
const has = (re, seconds = 20) => b.waitFor(async () => re.test(await text()), { timeout: seconds * 1000, message: `${re}` });
const fill = (name, value) => retryStale(async () => { const e = await b.$(`[name=${name}]`); await e.clear(); await e.type(value); });
const value = (name) => b.exec((n) => document.querySelector(`[name=${n}]`).value, name);
const click = (label) => retryStale(async () => {
  const e = await b.exec((t) => [...document.querySelectorAll('button, summary')].find((x) => x.textContent.trim() === t && x.offsetParent !== null) ?? null, label);
  if (!e) throw new Error(`no visible control "${label}"`);
  await b.wrap(e).click();
});
const row = (name) => b.exec((n) => [...document.querySelectorAll('tbody tr')].find((x) => x.querySelector('th').innerText.includes(n))?.innerText ?? '', name);
const good = async (name) => {
  // (one page without a menu: no banner; its live regions are the elements with role=status and role=alert)
  const p = (await b.exec(pageProblems)).filter((x) => !/^no (banner|polite live region|assertive live region)$/.test(x)).concat((await b.exec(overflowProblems, 320)).bad ?? []);
  check(p.length === 0, `${name}: labels, names, nothing wider than a narrow page`, p);
};
const signIn = async () => {
  await b.get(`${URL_}/`);
  await b.waitCss('[name=operator]');
  await fill('operator', OPERATOR);
  await fill('password', PASSWORD);
  await click('Sign in');
  await has(/Add a server/);
};

async function enroll(id, server) {
  const t = await terminal(server);
  if (!await b.exec(() => document.querySelector('details').open)) await click('Add a server');
  await has(/Fingerprint of this host:\s+[0-9a-f]{32}/);
  await fill('endpoint', addressOf(server));
  await fill('id', id);
  await fill('name', `Server ${id}`);
  await fill('code', t.code);
  if (id === 'one') { await shot('1_enroll'); await good('the form'); }
  await click('Enroll');
  await b.waitFor(async () => await value('code') === '', { message: 'the code to go from the screen' });
  await has(new RegExp(`Server ${id} is in this list now\\. Compare the fingerprint`), 30);
  const own = /Fingerprint of this host:\s+([0-9a-f]{32})/.exec(await text())[1];
  check(t.text().includes(`Key fingerprint: ${own.replace(/(.{4})(?!$)/g, '$1 ')}`), `${id}: the page and root's terminal show the same fingerprint`, t.text());
  if (id === 'one') { await shot('2_waiting'); check(!karictl(server, 'remote', 'peers').includes('webadmin'), 'the server has no such peer yet'); }
  await t.answer('y');
  await t.closed;
  await b.waitFor(async () => /OK/.test(await row(`Server ${id}`)), { timeout: 90000, message: `the state of ${id}` });
  check(/KariDNS \d+\.\d+\.\d+.*zones in the configuration/s.test(await row(`Server ${id}`)), `${id}: enrolled in the page, approved by root, and its state is there`, await row(`Server ${id}`));
}

try {
  await signIn();
  check(/no list of servers yet/.test(await text()), 'signed in with the operator file; this browser has no list yet');
  await enroll('one', 'a');
  await enroll('two', 'b');
  check(/This host may: read, reload/.test(await row('Server one')), 'what this host may do, as the server says it');
  await has(/The serials of \d+ zones were compared, on 2 servers\./);
  check(!/__default__/.test(await text()) && (!HAVE_DB || /only the zones in memory were compared/.test(await text())), 'how many zones were compared, and what was not', await text());
  await shot('3_state');
  await good('the list');

  await b.exec(() => { for (const x of document.querySelectorAll('tbody input[type=checkbox]')) x.click(); });
  await click('Run');
  await has(/Server one: OK - reloaded.*Server two: OK - reloaded/s, 60);
  check(true, 'reload on both servers');
  await fill('zone', 'nosuch.test');
  await click('Run');
  await has(/Server two: The server does not have this zone/, 60);
  check(true, 'a zone that is not there, in words');
  await shot('4_results');

  // a new key of a server while a form is filled in
  await click('Add a server');
  await fill('code', 'HALF OF A CODE');
  const key = () => row('Server two').then((x) => /[0-9a-f]{32}/.exec(x)[0]);
  const before = await key();
  karictl('b', 'remote', 'rotate', '--server-key');
  await b.waitFor(async () => await key() !== before, { timeout: 120000, message: 'the new fingerprint in the row' });
  check(/new server key +confirmed/.test(karictl('b', 'remote', 'peers')), 'a new key of the server reached the list, and was confirmed', karictl('b', 'remote', 'peers'));
  check(await value('code') === 'HALF OF A CODE' && await value('zone') === 'nosuch.test' && await b.exec(() => document.querySelectorAll('tbody input:checked').length) === 2, 'what was typed and selected is still there');

  // the page again: the list is in this browser, and has the new key
  await b.refresh();
  await b.waitFor(async () => /OK/.test(await row('Server one')) && /OK/.test(await row('Server two')), { timeout: 90000, message: 'the state after the page was loaded again' });
  check(await key() !== before, 'the page loaded again has the saved list');

  // a second browser: the same server cannot be enrolled there, the file can be read
  await click('Export the list');
  const file = path.join(started.downloads, 'servers.karidns-fleet');
  await b.waitFor(() => fs.existsSync(file) && fs.statSync(file).size > 1000, { message: 'the exported file' });
  await click('Log out');
  await b.waitCss('[name=operator]');
  await b.execAsync(() => new Promise((resolve, reject) => { const r = indexedDB.deleteDatabase('karidns-fleet'); r.onsuccess = () => resolve(true); r.onblocked = () => resolve('blocked'); r.onerror = () => reject(r.error); }));
  await signIn();
  await has(/no list of servers yet/);
  await (await b.$('[name=file]')).type(file);
  await click('Import');
  await b.waitFor(async () => /OK/.test(await row('Server one')) && /OK/.test(await row('Server two')), { timeout: 90000, message: 'the state in the second browser' });
  check(true, 'a browser without a list has it from the file');
  const cookies = await b.cmd('GET', '/cookie');
  check(cookies.every((c) => c.httpOnly), 'no script can read the session', cookies.map((c) => c.name));
} catch (e) {
  await b.screenshot(path.join(DIR, 'shots', 'failure.png')).catch(() => {});
  if (SHOTS) await b.screenshot(path.join(SHOTS, 'failure.png')).catch(() => {});
  check(false, 'the scenario ends early', `${e.stack}\n${await text().catch(() => '')}`);
}
const status = summary();
await started.stop();
process.exit(status);
