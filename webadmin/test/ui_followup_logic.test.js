// The logic of the screens (no DOM) and the pieces that need the real service, for the follow-up audit of 0.7: F-79 (an emptied TTL bound of a policy), F-84 (a principal that
// is not on the first page of its prefix), F-85 (the dataset of an audit row), F-86 (more than one domain-master grant on a zone), F-88 (names with the dots of UTS #46 and
// U-labels).  Each failed on main 76e8ade.

import test from 'node:test';
import assert from 'node:assert/strict';
import { bootApp, reply, flush, findAll, GRANT_GLOBAL, POLICY } from './ui_boot.js';
import { deploy, cast } from './helpers.js';
import { policyBody, lookupPrincipal, datasetOfRow, auditQuery, policyWithin, LOOKUP_PAGES } from '../ui/js/adminlib.js';
import { rrsetsFromLines } from '../ui/js/views/zonecreate.js';
import { absName, zoneAbs, ttlRange } from '../ui/js/zonelib.js';

// ------------------------------------------------------------------------------------------------------------------------------------ F-79
test('F-79: an emptied TTL bound is sent as "no limit", and the service takes it (a PATCH that leaves it out kept the old bound)', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const root = d.as(await d.login('root', 'correct horse battery'));
    const made = await root('POST', '/rr-policies', { body: { name: 'p79', allowed_types: ['A'], ttl_min: 300, ttl_max: 3600 } });
    assert.equal(made.status, 201);
    const id = made.body.policy.id;
    const { body } = policyBody({ name: 'p79', types: 'A', ttl_min: '', ttl_max: '', max_rr: '' });
    assert.deepEqual([body.ttl_min, body.ttl_max], [0, 2147483647]);
    const r = await root('PATCH', `/rr-policies/${id}`, { body });
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.policy.ttl_min, r.body.policy.ttl_max], [0, 2147483647], 'the policy has no bounds now, as the form says');
    // one bound typed, the other emptied: the typed one and "no limit" (not a refusal against the old bound of the other)
    const r2 = await root('PATCH', `/rr-policies/${id}`, { body: policyBody({ name: 'p79', types: 'A', ttl_min: '7200', ttl_max: '', max_rr: '' }).body });
    assert.equal(r2.status, 200);
    assert.deepEqual([r2.body.policy.ttl_min, r2.body.policy.ttl_max], [7200, 2147483647]);
    const r3 = await root('PATCH', `/rr-policies/${id}`, { body: policyBody({ name: 'p79', types: 'A', ttl_min: '', ttl_max: '60', max_rr: '' }).body });
    assert.equal(r3.status, 200);
    assert.deepEqual([r3.body.policy.ttl_min, r3.body.policy.ttl_max], [0, 60]);
    // a new policy made with the same form body gets the same bounds as the service's defaults
    const c = await root('POST', '/rr-policies', { body: policyBody({ name: 'p79b', types: 'A', ttl_min: '', ttl_max: '', max_rr: '' }).body });
    assert.equal(c.status, 201);
    assert.deepEqual([c.body.policy.ttl_min, c.body.policy.ttl_max], [0, 2147483647]);
  } finally {
    await d.close();
  }
});

test('F-79: the policy form sends both bounds in the PATCH of the edit screen', async () => {
  const sent = [];
  const ui = await bootApp({ routes: {
    'GET /rr-policies': () => reply(200, { policies: [{ ...POLICY, id: 4, name: 'p', allowed_types: ['A'], ttl_min: 300, ttl_max: 3600 }], next_cursor: null }),
    'PATCH /rr-policies/4': (b) => { sent.push(b); return reply(200, { policy: { ...POLICY, id: 4 } }); },
  }, hash: '#/admin/policies' });
  await ui.click(ui.button(/^Edit$/));
  ui.type(ui.input('ttl_min'), '');
  ui.type(ui.input('ttl_max'), '');
  await ui.submit(findAll(ui.root, (e) => e.tagName === 'FORM').find((f) => f.querySelector('input[name=ttl_min]')));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].ttl_min, 0);
  assert.equal(sent[0].ttl_max, 2147483647);
  assert.deepEqual(Object.keys(sent[0]), ['ttl_min', 'ttl_max'], 'and nothing that was not changed (R4-16)');
  await flush();
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-84
test('F-84: a principal whose name is a prefix of 100 older ones is found (the next pages of the prefix are read)', async () => {
  const d = await deploy();
  try {
    await cast(d);
    const root = d.as(await d.login('root', 'correct horse battery'));
    for (let i = 0; i < 100; i++) await d.makeUser(`ops-${String(i).padStart(3, '0')}`, null);
    const opsId = await d.makeUser('ops', null);
    const api = { get: async (p, { query }) => { const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined)).toString(); const r = await root('GET', `${p}?${qs}`); if (r.status !== 200) throw new Error(String(r.status)); return r.body; } };
    const found = await lookupPrincipal(api, 'ops');
    assert.equal(found?.id, opsId);
    assert.equal(await lookupPrincipal(api, 'op'), null, 'a name that is only a prefix is none');
  } finally {
    await d.close();
  }
});

test('F-84: the pages are followed up to a bound, and a name that is on none ends the search', async () => {
  let pages = 0;
  const endless = { get: async (p, { query }) => { pages++; return { principals: [{ id: pages, name: `x-${pages}` }], next_cursor: `c${pages}` }; } };
  assert.equal(await lookupPrincipal(endless, 'x'), null);
  assert.equal(pages, LOOKUP_PAGES);
  const seen = [];
  const two = { get: async (p, { query }) => { seen.push(query.cursor); return query.cursor ? { principals: [{ id: 2, name: 'Ops' }], next_cursor: null } : { principals: [{ id: 1, name: 'ops-1' }], next_cursor: 'n' }; } };
  assert.deepEqual(await lookupPrincipal(two, 'ops', 'user'), { id: 2, name: 'Ops' });
  assert.deepEqual(seen, [undefined, 'n']);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-85
test('F-85: the dataset of an audit row is the one whose schema the row has, whatever the names are', () => {
  const ds = [{ name: 'main', schema: 'public' }, { name: 'external', schema: 'pdns_ext' }];
  assert.equal(datasetOfRow(ds, 'pdns_ext'), 'external');
  assert.equal(datasetOfRow(ds, 'public'), 'main');
  assert.equal(datasetOfRow(ds, 'nowhere'), null);
  assert.equal(datasetOfRow([{ name: 'public', schema: 'x' }, { name: 'x', schema: 'public' }], 'public'), 'x', 'a dataset named like another one\'s schema is not it');
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-86
const narrow = { ...POLICY, id: 1, ttl_min: 3600, ttl_max: 3600 };
const wide = { ...POLICY, id: 2, ttl_min: 60, ttl_max: 86400 };

test('F-86: the TTL hint is the span of all the grants of the zone', () => {
  assert.deepEqual(ttlRange([{ role: 'domain_master', policy: narrow }, { role: 'domain_master', policy: wide }]), [60, 86400]);
  assert.deepEqual(ttlRange([{ role: 'domain_master', policy: wide }, { role: 'domain_master', policy: narrow }]), [60, 86400]);
  assert.deepEqual(ttlRange([{ role: 'x' }, { role: 'domain_master', policy: narrow }]), [3600, 3600]);
  assert.equal(ttlRange([{ role: 'x' }]), null);
});

test('F-86: a domain master with two grants on a zone is offered the policies of either (the rule of the service: any grant will do)', async () => {
  const mk = (id, name, over = {}) => ({ ...POLICY, id, name, allowed_types: ['A'], allow_wildcard: false, allow_delegation: false, apex_editable: false, ...over });
  const pNarrow = mk(11, 'narrow', { ttl_min: 3600, ttl_max: 3600 });
  const pWide = mk(12, 'wide', { ttl_min: 60, ttl_max: 86400 });
  const info = {
    name: 'example.test.', id: 1, kind: 'NATIVE', serial: 10, catalog: null, master: null, account: null, presigned: false, signer: false, nsec3param: null, generation: 5, changed_at: 'x',
    views: [], signer_state: null, waiting_for_signer: false, last_reload_request: null, role: 'domain_master',
    grants: [{ id: 1, role: 'domain_master', dataset: 'main', zone: 'example.test.', suffix: null, policy: pNarrow }, { id: 2, role: 'domain_master', dataset: 'main', zone: 'example.test.', suffix: null, policy: pWide }],
  };
  // the policy the person offers: within the wide one only
  const target = mk(13, 'target', { ttl_min: 120, ttl_max: 7200 });
  assert.equal(policyWithin(target, pNarrow), false);
  assert.equal(policyWithin(target, pWide), true);
  const ui = await bootApp({ routes: {
    'GET /datasets/main/zones/example.test.': () => reply(200, { zone: info }),
    'GET /grants': () => reply(200, { grants: [], next_cursor: null }),
    'GET /rr-policies': () => reply(200, { policies: [pNarrow, pWide, target], next_cursor: null }),
  }, hash: '#/zones/main/example.test./grants', me: { global: false, grants: [] } });
  const opts = ui.input('policy').querySelectorAll('option').map((o) => o.textContent);
  assert.deepEqual(opts, ['narrow', 'wide', 'target']);
  // the header names both policies
  assert.match(ui.text(), /narrow/);
});

// ------------------------------------------------------------------------------------------------------------------------------------ F-88
test('F-88: the audit filter takes a zone as a U-label, with the dots of UTS #46', () => {
  assert.deepEqual(auditQuery({ zone: '例え.テスト' }).query.zone, '例え.テスト');
  assert.deepEqual(auditQuery({ zone: '例え。テスト' }).query.zone, '例え。テスト');
  assert.equal(auditQuery({ zone: 'xn--r8jz45g.xn--zckzah' }).query.zone, 'xn--r8jz45g.xn--zckzah');
  assert.deepEqual(auditQuery({ zone: 'bad zone' }), { error: 'zone' });
  assert.deepEqual(auditQuery({ zone: 'a\u0000b' }), { error: 'zone' });
  assert.deepEqual(auditQuery({ zone: 'x\u0085y' }), { error: 'zone' });
  assert.deepEqual(auditQuery({ zone: `${'a'.repeat(256)}` }), { error: 'zone' });
});

test('F-88: a zone typed with ideographic dots is the same zone as with ASCII dots, for the owner names of the form', () => {
  assert.equal(zoneAbs('例え。テスト。'), '例え.テスト.');
  assert.equal(zoneAbs('例え。テスト'), '例え.テスト.');
  assert.equal(zoneAbs('例え．テスト'), '例え.テスト.');
  assert.equal(zoneAbs('例え｡テスト'), '例え.テスト.');
  assert.equal(zoneAbs(' New.Test. '), 'new.test.');
  assert.equal(zoneAbs(''), '.');
  const rr = (line, zone) => rrsetsFromLines(line, zoneAbs(zone)).rrsets[0].name;
  assert.equal(rr('www A 192.0.2.1', '例え。テスト。'), 'www.例え.テスト.');
  assert.equal(rr('www A 192.0.2.1', '例え。テスト'), 'www.例え.テスト.');
  assert.equal(rr('www.例え.テスト A 192.0.2.1', '例え。テスト'), 'www.例え.テスト.', 'an owner that is absolute in the zone is not given the zone again');
  assert.equal(rr('www.例え。テスト。 A 192.0.2.1', '例え。テスト'), 'www.例え.テスト.');
  assert.equal(rr('www.例え.テスト A 192.0.2.1', '例え.テスト'), 'www.例え.テスト.');
  assert.equal(rr('www A 192.0.2.1', 'example.test'), 'www.example.test.');
  // absName takes a zone that was typed with the dots as well
  assert.equal(absName('www.例え.テスト', '例え。テスト.'), 'www.例え.テスト.');
  assert.equal(absName('@', 'example.test.'), 'example.test.');
});
