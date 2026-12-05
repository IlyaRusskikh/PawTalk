import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import test from 'node:test';
import membershipClient from '../electron/membership-client.cjs';
import helper from '../electron/protected-relay-operator.cjs';
import ipc from '../electron/protected-relay-operator-ipc.cjs';
import shared from '../../../../shared/membership.cjs';

const now = Date.now();
const serverId = 'a'.repeat(32);
const cutoverDigest = 'b'.repeat(64);
const base = 'https://community.example.test';
const fingerprint = '7'.repeat(64);
const token = Buffer.alloc(32, 3).toString('base64url');
const effectiveProfileId = '4'.repeat(64);
const head = { revision: 3, operation: '5'.repeat(64), digest: '6'.repeat(64) };
const target = { profileId: '8'.repeat(64), grantId: 'grant-1', source: 1, issuedAtMs: now - 60_000, expiresAtMs: now + 60_000 };
const legacy = { ...target, profileId: 'older_Profile', grantId: 'old_grant', source: 2 };
const expiry = target.expiresAtMs + 600_000;
const grantPolicyHeader = { 'PawTalk-Relay-Operator-Policy': 'grant-lifetime-v1' };
const hostMaxGrantLifetimeMs = 7_200_000;
const grantPolicyResponse = {
  head, hostMaxGrantLifetimeMs, configuredMaxGrantLifetimeMs: 0, effectiveMaxGrantLifetimeMs: hostMaxGrantLifetimeMs,
};

async function fixture() {
  const requests = [];
  const deviceRecord = JSON.stringify({ root: '01'.repeat(32), device: '02'.repeat(32) });
  let visit = ({ path, body }) => {
    if (path === '/access') return Response.json(view);
    if (path === '/grants/list') return Response.json({ head, grants: { version: 1, observedAtMs: now, entries: [target, legacy] } });
    if (path === '/grants/expiry') return Response.json({ revision: 4, operation: body.operationId, digest: '9'.repeat(64) });
    assert.fail(`Unexpected operation ${path}`);
  };
  const client = new membershipClient.MembershipClient({
    credentials: { load: async () => deviceRecord }, async fetcher(url, options) {
      assert.equal(new URL(url).origin, base);
      assert.equal(options.pawtalkTLSFingerprint, fingerprint);
      assert.equal(options.redirect, 'error');
      const path = new URL(url).pathname;
      if (path === '/api/v3/session/challenge') return Response.json({ serverId, cutoverDigest, binding: fingerprint,
        apiProtocolVersion: 3, nonce: '0'.repeat(64), expiresAt: now + 60_000 });
      if (path === '/api/v3/session/open') return Response.json({ token, profileId: effectiveProfileId, deviceId: local.deviceId,
        sessionId: 'd'.repeat(32), expiresAt: now + 180_000 });
      assert.equal(options.headers.Authorization, 'Bearer ' + token);
      assert.equal(options.method, /\/(access|health|audit|grant-lifetime)$/.test(path) ? 'GET' : 'POST');
      const body = options.body === undefined ? undefined : JSON.parse(options.body);
      const request = { path: path.replace('/api/v3/relay/operator', ''), body };
      if (body !== undefined) assert.equal(options.headers['Content-Type'], 'application/json');
      requests.push(request);
      return visit(request);
    },
  });
  client.pinnedMembershipTransport = async () => ({ base, fingerprint });
  const local = await client.identity();
  assert.notEqual(local.profileId, effectiveProfileId);
  const view = { serverId, cutoverDigest, relayId: 'c'.repeat(64), generationId: 'd'.repeat(64), originalProfileId: local.profileId,
    effectiveProfileId, deviceId: local.deviceId, scopes: 7, head, observedAtMs: now };
  const connection = await client.openProtectedRuntimeSession(serverId, cutoverDigest);
  let current = connection;
  let authorized = true;
  let shiftedByMs = 0;
  const actions = ipc.createProtectedRelayOperatorActions({ client, getConnection: () => current, clock: () => Date.now() + shiftedByMs, authorize: () => {
    if (!authorized) throw new Error('Unbound document');
  } });
  const call = (action, input = {}) => actions['relay.operator.' + action]({ serverId, ...input }, {});
  const start = () => call('list');
  const preview = (page, grant = target) => call('previewExpiry', { pageId: page.pageId, profileId: grant.profileId, grantId: grant.grantId, expiresAtMs: expiry });
  const replaceVisit = handler => { const previous = visit; visit = request => handler(request, previous); };
  return { call, local, view, requests, start, preview, replaceVisit, renew: () => { current = { ...connection }; }, blur: () => { authorized = false; },
    reconnect: async () => { current = await client.openProtectedRuntimeSession(serverId, cutoverDigest); },
    shiftClock: value => { shiftedByMs = value; } };
}

function assertAccess({ viewId, ...projection }, expected) {
  assert.match(viewId, /^[0-9a-f]{32}$/);
  assert.deepEqual(projection, expected);
  return viewId;
}

test('Relay presentation identity changes with operator scope but not unrelated authority writes', async () => {
  const { call, view, start, preview, replaceVisit, reconnect } = await fixture();
  let scopes = 7;
  let nextHead = head;
  let denied = false;
  replaceVisit((request, previous) => {
    if (request.path === '/grants/list') return Response.json({
      head: nextHead, grants: { version: 1, observedAtMs: now, entries: [target, legacy] },
    });
    if (request.path !== '/access') return previous(request);
    if (denied) return Response.json({ error: { code: 'RELAY_OPERATOR_DENIED' } }, { status: 403 });
    return Response.json({ ...view, scopes, head: nextHead });
  });
  const first = assertAccess(await call('access'), { canList: true });
  assert.equal(assertAccess(await call('access'), { canList: true }), first);
  const oldPage = await start();
  assert.equal(oldPage.canEdit, true);
  nextHead = { ...head, revision: head.revision + 1 };
  assert.equal(assertAccess(await call('access'), { canList: true }), first);

  scopes = 3;
  const readOnly = assertAccess(await call('access'), { canList: true });
  assert.notEqual(readOnly, first);
  await assert.rejects(preview(oldPage), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal((await start()).canEdit, false);

  await reconnect();
  const rebound = assertAccess(await call('access'), { canList: true });
  assert.notEqual(rebound, readOnly);
  const delayed = Promise.withResolvers();
  const started = Promise.withResolvers();
  let holdNext = true;
  replaceVisit((request, previous) => {
    if (request.path !== '/access' || !holdNext) return previous(request);
    holdNext = false;
    started.resolve();
    return delayed.promise;
  });
  const obsolete = assert.rejects(call('access'), { code: 'NOT_CONNECTED' });
  await started.promise;
  assert.equal(assertAccess(await call('access'), { canList: true }), rebound);
  delayed.resolve(Response.json({ error: { code: 'RELAY_OPERATOR_DENIED' } }, { status: 403 }));
  await obsolete;
  assert.equal(assertAccess(await call('access'), { canList: true }), rebound);
  denied = true;
  assert.equal(await call('access'), null);
});

test('current linked Community device signs exact Relay expiry and only the Main preview target can commit', async () => {
  const { call, local, view, requests, start, preview } = await fixture();
  assertAccess(await call('access'), { canList: true });
  const page = await start();
  assert.deepEqual(page.entries, [target, legacy]);
  assert.deepEqual(requests.at(-1), { path: '/grants/list', body: { cursor: '' } });
  assert.equal(page.canEdit, true);
  assert.equal(Object.hasOwn(page, 'head'), false);
  await assert.rejects(preview(page, legacy), { code: 'INVALID_INPUT' });
  const first = await preview(page);
  await call('cancelExpiry', { previewId: first.previewId });
  await assert.rejects(call('commitExpiry', { previewId: first.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  const confirmation = await preview(page);
  const result = await call('commitExpiry', { previewId: confirmation.previewId, grantId: 'untrusted edit' });
  assert.deepEqual(result, { expiresAtMs: expiry });
  const { body } = requests.at(-1);
  assert.equal(body.grantId, target.grantId);
  assert.equal(body.profileId, target.profileId);
  assert.equal(body.serverId, serverId);
  assert.equal(body.cutoverDigest, cutoverDigest);
  assert.equal(body.expectedExpiresAtMs, target.expiresAtMs);
  assert.equal(body.expiresAtMs, expiry);
  assert.equal(body.validUntilMs, confirmation.validUntilMs);
  assert.equal(body.headRevision, head.revision);
  const frame = shared.signatureFrame('pawtalk-protected-relay-grant-expiry-v1', serverId, cutoverDigest, view.relayId, view.generationId,
    local.profileId, effectiveProfileId, local.deviceId, head.operation, head.digest, String(head.revision), body.operationId,
    target.profileId, target.grantId, String(target.expiresAtMs), String(expiry), String(body.validUntilMs));
  assert.equal(verify(null, frame, createPublicKey(local.device), Buffer.from(body.signature, 'base64url')), true);
  await assert.rejects(call('commitExpiry', { previewId: confirmation.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  assert.equal(requests.filter(request => request.path === '/grants/expiry').length, 1);
});

test('Relay policy-only actor signs one exact duration with short-lived Main confirmation', async () => {
  const { call, local, view, requests, replaceVisit } = await fixture();
  replaceVisit((request, previous) => {
    if (request.path === '/access') return Response.json({ ...view, scopes: 17 }, { headers: grantPolicyHeader });
    if (request.path === '/policy/grant-lifetime') return Response.json(grantPolicyResponse);
    if (request.path === '/policy/grant-lifetime/set') return Response.json({ revision: 4, operation: request.body.operationId, digest: '9'.repeat(64) });
    return previous(request);
  });
  assertAccess(await call('access'), { canList: false, canManageGrantPolicy: true });
  await assert.rejects(call('list'), { code: 'RELAY_OPERATOR_DENIED' });
  const { viewId, ...projection } = await call('grantPolicy.read');
  assert.deepEqual(projection, { hostMaxGrantLifetimeMs, configuredMaxGrantLifetimeMs: 0, effectiveMaxGrantLifetimeMs: hostMaxGrantLifetimeMs });
  const preview = maxGrantLifetimeMs => call('grantPolicy.preview', { viewId, maxGrantLifetimeMs });
  for (const invalid of [-1, 0, 0.1, '3600000', hostMaxGrantLifetimeMs + 1]) {
    await assert.rejects(preview(invalid), { code: 'INVALID_INPUT' });
  }
  const cancelled = await preview(3_600_000);
  await call('grantPolicy.cancel', { previewId: cancelled.previewId });
  await assert.rejects(call('grantPolicy.commit', { previewId: cancelled.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  const reviewed = await preview(3_600_000);
  assert.deepEqual(Object.keys(reviewed).sort(), ['configuredMaxGrantLifetimeMs', 'maxGrantLifetimeMs', 'previewId']);
  await call('grantPolicy.commit', { previewId: reviewed.previewId, maxGrantLifetimeMs: hostMaxGrantLifetimeMs });
  await assert.rejects(call('grantPolicy.commit', { previewId: reviewed.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  const sets = requests.filter(request => request.path === '/policy/grant-lifetime/set');
  assert.equal(sets.length, 1);
  const { body } = sets[0];
  assert.equal(body.maxGrantLifetimeMs, 3_600_000);
  assert.equal(Object.hasOwn(body, 'profileId'), false);
  const frame = shared.signatureFrame('pawtalk-protected-relay-grant-lifetime-policy-v1', serverId, cutoverDigest, view.relayId,
    view.generationId, local.profileId, effectiveProfileId, local.deviceId, head.operation, head.digest, String(head.revision),
    body.operationId, '3600000', String(body.validUntilMs));
  assert.ok(verify(null, frame, createPublicKey(local.device), Buffer.from(body.signature, 'base64url')));
});

test('Relay lifetime policy refuses legacy capability, inherited rights, malformed readings and stale approval', async () => {
  const { call, view, requests, replaceVisit, renew, shiftClock } = await fixture();
  let scopes = 17;
  let headers = {};
  let observed = grantPolicyResponse;
  let accessHead = head;
  replaceVisit((request, previous) => {
    if (request.path === '/access') return Response.json({ ...view, scopes, head: accessHead }, { headers });
    if (request.path === '/policy/grant-lifetime') return Response.json(observed);
    return previous(request);
  });
  assertAccess(await call('access'), { canList: false });
  await assert.rejects(call('grantPolicy.read'), { code: 'RELAY_OPERATOR_DENIED' });
  headers = grantPolicyHeader;
  scopes = 7;
  assertAccess(await call('access'), { canList: true });
  await assert.rejects(call('grantPolicy.read'), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal(requests.some(({ path }) => path === '/policy/grant-lifetime'), false);
  scopes = 17;
  observed = { ...grantPolicyResponse, effectiveMaxGrantLifetimeMs: 1 };
  await assert.rejects(call('grantPolicy.read'), { code: 'INVALID_API_RESPONSE' });
  observed = { ...grantPolicyResponse, configuredMaxGrantLifetimeMs: 10_800_000 };
  const { viewId } = await call('grantPolicy.read');
  const preview = await call('grantPolicy.preview', { viewId, maxGrantLifetimeMs: 0 });
  accessHead = { ...head, revision: 4, operation: 'a'.repeat(64) };
  observed = { ...observed, head: accessHead };
  await assert.rejects(call('grantPolicy.commit', { previewId: preview.previewId }), { code: 'RELAY_OPERATOR_HEAD_CHANGED' });
  const newer = await call('grantPolicy.read');
  const expired = await call('grantPolicy.preview', { viewId: newer.viewId, maxGrantLifetimeMs: 0 });
  shiftClock(46_000);
  await assert.rejects(call('grantPolicy.commit', { previewId: expired.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  shiftClock(0);
  await assert.rejects(call('grantPolicy.commit', { previewId: expired.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  const cancelled = await call('grantPolicy.preview', { viewId: newer.viewId, maxGrantLifetimeMs: 0 });
  renew();
  await assert.rejects(call('grantPolicy.commit', { previewId: cancelled.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
  assert.equal(requests.some(({ path }) => path.endsWith('/set')), false);
});

test('absent old wire, isolated view right and malformed projections fail closed', async () => {
  const old = await fixture();
  old.replaceVisit(({ path }) => { assert.equal(path, '/access'); return new Response('404 page not found', { status: 404 }); });
  assert.equal(await old.call('access'), null);
  const limited = await fixture();
  limited.view.scopes = 1;
  assertAccess(await limited.call('access'), { canList: false });
  await assert.rejects(limited.start(), { code: 'RELAY_OPERATOR_DENIED' });
  assert.ok(limited.requests.every(({ path }) => path === '/access'));
  const malformed = await fixture();
  malformed.view.deviceId = 'e'.repeat(64);
  await assert.rejects(malformed.call('access'), { code: 'INVALID_API_RESPONSE' });
  const readOnly = await fixture();
  readOnly.view.scopes = 3;
  const page = await readOnly.start();
  assert.equal(page.canEdit, false);
  await assert.rejects(readOnly.preview(page), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal(helper.readRelayOperatorPage({ head, grants: { version: 1, observedAtMs: now, entries: [target, target] } }, ''), null);
});

test('stale head, renewed session and changed document reject an old preview before signing', async () => {
  for (const change of ['host', 'session', 'document']) {
    const fixtureState = await fixture();
    const confirmation = await fixtureState.preview(await fixtureState.start());
    if (change === 'host') fixtureState.view.head = { ...head, revision: 4 };
    if (change === 'session') fixtureState.renew();
    if (change === 'document') fixtureState.blur();
    await assert.rejects(fixtureState.call('commitExpiry', { previewId: confirmation.previewId }), {
      code: { host: 'RELAY_GRANT_CHANGED', session: 'RELAY_PREVIEW_EXPIRED', document: 'NOT_CONNECTED' }[change],
    });
    assert.ok(fixtureState.requests.every(({ path }) => path !== '/grants/expiry'));
  }
});

test('pagination hides the cursor, binds it to the current page and restarts on a stale head', async () => {
  const fixtureState = await fixture();
  const entries = Array.from({ length: 8 }, (_, index) => ({ ...target, grantId: 'grant-' + index }));
  fixtureState.replaceVisit(({ path, body }, previous) => path === '/grants/list' ? Response.json({ head, grants: {
    version: 1, observedAtMs: now, entries: body.cursor ? [legacy] : entries, ...(!body.cursor && { next: 'c3RyaWN0' }),
  } }) : previous({ path, body }));
  const first = await fixtureState.start();
  assert.equal(first.hasMore, true);
  assert.equal(Object.hasOwn(first, 'next'), false);
  const next = await fixtureState.call('list', { pageId: first.pageId, cursor: 'renderer-controlled' });
  assert.equal(next.hasMore, false);
  assert.deepEqual(next.entries, [legacy]);
  assert.equal(fixtureState.requests.at(-1).body.cursor, 'c3RyaWN0');
  await assert.rejects(fixtureState.call('list', { pageId: first.pageId }), { code: 'RELAY_GRANT_CHANGED' });
  const refreshed = await fixtureState.start();
  fixtureState.view.head = { ...head, revision: 4 };
  await assert.rejects(fixtureState.call('list', { pageId: refreshed.pageId }), { code: 'RELAY_GRANT_CHANGED' });
});

test('expanded operator actions require a verified advertisement and preserve exact typed target confirmations', async () => {
  const state = await fixture();
  const { call, start, view, local, requests } = state;
  const unmanaged = await start();
  assert.equal(unmanaged.canMutate, undefined);
  await assert.rejects(call('previewAction', { pageId: unmanaged.pageId, kind: 'issue', profileId: target.profileId, expiresAtMs: expiry }),
    { code: 'RELAY_OPERATOR_DENIED' });
  let banned = false;
  let revision = 0;
  let advertise = true;
  const operations = [];
  state.replaceVisit(({ path, body }) => {
    if (path === '/access') return Response.json(view, { headers: advertise ? { 'PawTalk-Relay-Operator-Actions': 'issue,revoke,ban' } : {} });
    if (path === '/grants/list') return Response.json({ head: view.head, grants: { version: 1, observedAtMs: now, entries: [target] } });
    if (path === '/profiles/status') {
      assert.deepEqual(body, { profileId: target.profileId });
      return Response.json({ head: view.head, ...body, banRevision: revision, banned });
    }
    const common = [serverId, cutoverDigest, view.relayId, view.generationId, local.profileId, effectiveProfileId, local.deviceId,
      view.head.operation, view.head.digest, String(view.head.revision), body.operationId, target.profileId];
    assert.equal(body.profileId, target.profileId);
    let frame;
    if (path === '/grants/issue') {
      assert.match(body.grantId, /^[0-9a-f]{64}$/);
      assert.equal(body.expiresAtMs, expiry);
      frame = shared.signatureFrame('pawtalk-protected-relay-grant-issue-v1', ...common, body.grantId, String(expiry), String(body.validUntilMs));
    } else if (path === '/grants/revoke') {
      assert.equal(body.grantId, target.grantId);
      assert.equal(body.expectedExpiresAtMs, target.expiresAtMs);
      frame = shared.signatureFrame('pawtalk-protected-relay-grant-revoke-v1', ...common, target.grantId, String(target.expiresAtMs), String(body.validUntilMs));
    } else {
      assert.equal(path, '/profiles/ban');
      assert.equal(body.banned, !banned);
      assert.equal(body.expectedBanRevision, revision);
      frame = shared.signatureFrame('pawtalk-protected-relay-profile-ban-v1', ...common, String(revision), String(!banned), String(body.validUntilMs));
      banned = body.banned;
      revision++;
    }
    assert.equal(verify(null, frame, createPublicKey(local.device), Buffer.from(body.signature, 'base64url')), true);
    operations.push({ path, body });
    view.head = { revision: view.head.revision + 1, operation: body.operationId, digest: 'c'.repeat(64) };
    return Response.json(view.head);
  });
  const action = (page, kind, input = {}) => call('previewAction', { pageId: page.pageId, kind, profileId: target.profileId, ...input });
  const complete = async (kind, input) => {
    const page = await start();
    assert.equal(page.canMutate, true);
    assert.equal(page.canReadProfileStatus, true);
    const preview = await action(page, kind, input);
    assert.equal(preview.kind, kind);
    assert.equal(preview.profileId, target.profileId);
    assert.deepEqual(await call('commitAction', { previewId: preview.previewId, kind: 'issue', profileId: legacy.profileId }), { kind });
    await assert.rejects(call('commitAction', { previewId: preview.previewId }), { code: 'RELAY_PREVIEW_EXPIRED' });
    return preview;
  };
  const page = await start();
  assert.deepEqual(await call('profileStatus', { pageId: page.pageId, profileId: target.profileId }), { profileId: target.profileId, banned: false });
  await assert.rejects(action(page, 'revoke', { grantId: 'stale-other-grant' }), { code: 'RELAY_GRANT_CHANGED' });
  const stale = await action(page, 'issue', { expiresAtMs: expiry });
  advertise = false;
  await assert.rejects(call('commitAction', { previewId: stale.previewId }), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal(operations.length, 0);
  advertise = true;
  const issued = await complete('issue', { expiresAtMs: expiry });
  assert.equal(operations[0].body.grantId, issued.grantId);
  await complete('revoke', { grantId: target.grantId });
  await complete('ban');
  await assert.rejects(action(await start(), 'issue', { expiresAtMs: expiry }), { code: 'RELAY_PROFILE_BANNED' });
  await complete('lift');
  assert.deepEqual(operations.map(event => event.path), ['/grants/issue', '/grants/revoke', '/profiles/ban', '/profiles/ban']);
  const readOnly = await fixture();
  readOnly.view.scopes = 3;
  readOnly.replaceVisit(({ path, body }, standard) => path === '/access' ? Response.json(readOnly.view, {
    headers: { 'PawTalk-Relay-Operator-Actions': 'issue,revoke,ban' },
  }) : standard({ path, body }));
  const readPage = await readOnly.start();
  assert.equal(readPage.canReadProfileStatus, true);
  assert.equal(readPage.canMutate, false);
  await assert.rejects(readOnly.call('previewAction', { pageId: readPage.pageId, kind: 'ban', profileId: target.profileId }),
    { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal(requests.filter(({ path }) => path === '/profiles/ban').length, 2);
});

test('measured Relay health and audit require independent scope and never expose rejected or private observations', async () => {
  const state = await fixture();
  const { call, replaceVisit, requests, view } = state;
  const start = now - now % 60_000;
  const health = {
    head, diskPressure: 'low', brokerObservation: 'failed', health: {
      version: 1, serverId, observedAtMs: now, desiredMode: 'running', appliedMode: null, health: 'unknown', pressure: 'constrained',
      metrics: { profiles: { value: 0, limit: 4 }, externalProfiles: { value: 2, limit: 2 } },
    },
  };
  const audit = { head, version: 1, observedAtMs: now, coverageStartedAtMs: start - 180_000, earlierWindowsUnavailable: true,
    windows: [{ startMs: start - 60_000, partial: false, counts: { grantIssued: 2 } }, { startMs: start, partial: true, counts: {} }] };
  let advertisement = 'health,audit';
  replaceVisit(({ path }) => {
    if (path === '/access') return Response.json(view, { headers: { 'PawTalk-Relay-Operator-Observations': advertisement } });
    if (path === '/health') return Response.json(health);
    if (path === '/audit') return Response.json(audit);
    assert.fail(`Unexpected operation ${path}`);
  });
  view.scopes = 1;
  assertAccess(await call('access'), { canList: false, canViewHealth: true });
  await assert.rejects(call('audit'), { code: 'RELAY_OPERATOR_DENIED' });
  assert.ok(requests.every(({ path }) => path !== '/audit'));
  const sample = await call('health');
  assert.equal(sample.metrics.profiles.value, 0);
  assert.equal(sample.metrics.queueBytes, undefined);
  assert.equal(sample.brokerObservation, 'failed');
  assert.equal(sample.diskPressure, 'low');
  assert.equal(sample.appliedMode, null);
  assert.ok(!Object.hasOwn(sample, 'head'));
  health.health.disk = { freeBytes: 12345 };
  await assert.rejects(call('health'), { code: 'INVALID_API_RESPONSE' });
  delete health.health.disk;
  health.brokerObservation = 'observed';
  await assert.rejects(call('health'), { code: 'INVALID_API_RESPONSE' });
  health.brokerObservation = 'failed';
  view.scopes |= 32;
  assertAccess(await call('access'), { canList: false, canViewHealth: true, canViewAudit: true });
  const output = await call('audit');
  assert.deepEqual(output.windows, audit.windows);
  assert.equal(output.earlierWindowsUnavailable, true);
  audit.windows[1].partial = false;
  await assert.rejects(call('audit'), { code: 'INVALID_API_RESPONSE' });
  audit.windows[1].partial = true;
  audit.windows[1].counts.userId = 12;
  await assert.rejects(call('audit'), { code: 'INVALID_API_RESPONSE' });
  delete audit.windows[1].counts.userId;
  audit.head = { ...head, revision: 4 };
  await assert.rejects(call('audit'), { code: 'RELAY_OPERATOR_HEAD_CHANGED' });
  advertisement = 'audit';
  assertAccess(await call('access'), { canList: false, canViewAudit: true });
  await assert.rejects(call('health'), { code: 'RELAY_OPERATOR_DENIED' });
  advertisement = 'health,unknown';
  assertAccess(await call('access'), { canList: false });
});

test('Relay profile details require a current scoped page and preserve zero while redacting the authority head', async () => {
  const state = await fixture();
  const { call, replaceVisit, requests, view } = state;
  const measured = { head, profileId: target.profileId, observedAtMs: now, deviceCount: 0, lastActivityAtMs: now - 60_000 };
  let advertisement = 'v1';
  view.scopes = 3;
  replaceVisit(({ path, body }, fallback) => {
    if (path === '/access') return Response.json(view, { headers: { 'PawTalk-Relay-Operator-Profile-Details': advertisement } });
    if (path === '/profiles/details') {
      assert.deepEqual(body, { profileId: target.profileId });
      return Response.json(measured);
    }
    return fallback({ path, body });
  });
  const page = await state.start();
  assert.equal(page.canReadProfileDetails, true);
  assert.equal(page.canEdit, false);
  const input = { pageId: page.pageId, profileId: target.profileId };
  const details = await call('profileDetails', input);
  assert.equal(details.deviceCount, 0);
  assert.equal(Object.hasOwn(details, 'connections'), false);
  assert.equal(Object.hasOwn(details, 'head'), false);
  assert.equal(details.lastActivityAtMs, now - 60_000);
  await assert.rejects(call('profileDetails', { ...input, pageId: '4'.repeat(32) }), { code: 'INVALID_INPUT' });
  for (const [field, value] of [['addresses', ['private']], ['connections', -1], ['deviceCount', null], ['lastActivityAtMs', now + 1], ['profileId', '2'.repeat(64)]]) {
    const prior = measured[field];
    measured[field] = value;
    await assert.rejects(call('profileDetails', input), { code: 'INVALID_API_RESPONSE' });
    if (prior === undefined) delete measured[field];
    else measured[field] = prior;
  }
  measured.head = { ...head, revision: 4 };
  await assert.rejects(call('profileDetails', input), { code: 'RELAY_OPERATOR_HEAD_CHANGED' });
  const reads = requests.filter(({ path }) => path === '/profiles/details').length;
  advertisement = 'v1, v1';
  await assert.rejects(call('profileDetails', input), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal((await state.start()).canReadProfileDetails, undefined);
  advertisement = 'v1';
  const upgraded = await state.start();
  view.scopes = 1;
  await assert.rejects(call('profileDetails', { ...input, pageId: upgraded.pageId }), { code: 'RELAY_OPERATOR_DENIED' });
  assert.equal(requests.filter(({ path }) => path === '/profiles/details').length, reads);
});
