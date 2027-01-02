import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const id = value => createHash('sha256').update(value).digest('hex');
const source = readFileSync(new URL('../electron/friends-persistent-own-interactive-author.cjs', import.meta.url), 'utf8');

function fixture() {
  const states = new Map();
  const jobs = new Map();
  const terms = { category: 'poll', profileId: id('profile'), peerId: id('peer'),
    episodeId: id('episode'), nonce: id('nonce'), relayId: id('relay'), generationId: id('generation'),
    deviceIds: [id('device-a'), id('device-b')].sort(), expiresAtMs: 2000 };
  const localDeviceId = terms.deviceIds[0];
  const approval = { category: 'poll', consentDigest: id('consent') };
  const active = { role: 'sender', peerId: terms.peerId, episodeId: terms.episodeId };
  let allowed = true;
  let failEnqueue = false;
  let completedEvent = null;
  const mocks = {
    './friends-persistent-own-transfer-receipts.cjs': {
      registerPersistentOwnTransferArtifact: () => true },
    './friends-persistent-own-device-transfer-gate.cjs': {
      readPersistentOwnTransferApprovalFromTransaction: () => allowed ? approval : null,
      listCurrentPersistentOwnTransferJobsFromTransaction: () => allowed ? [active] : [],
    },
    './friends-own-interactive-author-jobs.cjs': {
      readCompletedOriginalFromTransaction: (_tx, request) =>
        request.eventId === completedEvent ? id('original-digest') : null,
      async enqueueOwnInteractiveAuthorJobFromTransaction(tx, input) {
        if (failEnqueue) throw new Error('injected enqueue failure');
        if (!await input.requireConsent(tx, input.approval)) return null;
        tx.jobs.set(input.body.event.id, input);
        return input;
      },
    },
  };
  const module = { exports: {} };
  runInNewContext(source, { module, Buffer, Date,
    require: name => mocks[name] ?? (name === 'node:crypto' ? { createHash } : assert.fail(name)) });
  const storage = { async transaction(work, beforeCommit) {
    const stagedStates = new Map(states);
    const stagedJobs = new Map(jobs);
    const result = await work({ jobs: stagedJobs,
      async getState(space, key) { const row = stagedStates.get(`${space}.${key}`); return row ? Buffer.from(row) : null; },
      async putState(space, key, bytes) { stagedStates.set(`${space}.${key}`, Buffer.from(bytes)); },
    });
    if (beforeCommit?.() !== true) throw new Error('current authority lost');
    states.clear(); for (const [key, value] of stagedStates) states.set(key, value);
    jobs.clear(); for (const [key, value] of stagedJobs) jobs.set(key, value);
    return result;
  } };
  const originals = [0, 1, 2].map(index => ({ index: index + 1, source: {
    scope: { peerId: terms.peerId }, body: { event: { id: id(`event-${index}`), type: 'poll.vote' } },
    originAuthorization: id('origin'), definitionDigest: id('definition'),
    eventDigest: id('original-digest'),
    pairRevision: 1, friendSinceMs: 1,
  } }));
  const readOriginals = (_tx, request) => ({ sources: originals.filter(entry => entry.index > request.after),
    cursor: 3, hasMore: false });
  const scan = () => module.exports.scanPersistentOwnInteractiveAuthors({ storage, terms, localDeviceId,
    approvalDigest: approval.consentDigest, requireCurrent: () => allowed,
    readOriginals, clock: () => 1000 });
  return { scan, states, jobs, setAllowed(value) { allowed = value; },
    setFailEnqueue(value) { failEnqueue = value; },
    setCompleted(value) { completedEvent = value; }, originals };
}

test('persistent original-author scan commits exact jobs with cursor and does not replay after restart', async () => {
  const item = fixture();
  assert.equal(await item.scan(), 3);
  assert.equal(item.jobs.size, 3);
  assert.equal(await item.scan(), 0);
  assert.equal(item.jobs.size, 3);
  item.setAllowed(false);
  assert.equal(await item.scan(), 0);
});

test('failed protected job enqueue cannot advance the original-author cursor', async () => {
  const item = fixture();
  item.setFailEnqueue(true);
  await assert.rejects(item.scan(), /injected enqueue failure/);
  assert.equal(item.states.size, 0);
  assert.equal(item.jobs.size, 0);
  item.setFailEnqueue(false);
  assert.equal(await item.scan(), 3);
});

test('a previously confirmed original is never queued again under a fresh consent', async () => {
  const item = fixture();
  item.setCompleted(item.originals[0].source.body.event.id);
  assert.equal(await item.scan(), 2);
  assert.equal(item.jobs.size, 2);
});
