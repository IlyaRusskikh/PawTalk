import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import inboxWorker from '../electron/dm-relay-inbox-worker.cjs';

const { createRelayInboxWorker } = inboxWorker;
const local = { profileId: 'a'.repeat(64), deviceId: 'b'.repeat(64) };
const cursor = 'c'.repeat(64);
const resolvePeer = async () => null;
const finished = { nextCursor: null };
const snapshotLimit = 192;

function fixture(t, processPage, overrides = {}) {
  const started = performance.now();
  const worker = createRelayInboxWorker({
    local, resolvePeer, processPage, nowMs: () => Math.floor(performance.now() - started),
    idleDelayMs: 5, pageDelayMs: 1, ...overrides,
  });
  t.after(() => worker.stop());
  return worker;
}

function route(index, beforeOpen) {
  const attempts = [];
  return {
    attempts,
    config: {
      id: index.toString(16).padStart(64, '0'),
      relayId: index.toString(16).padStart(64, '0'),
      generationId: 'd'.repeat(64),
      expiresAtMs: 10_000,
      async open(signal) {
        const attempt = {
          signal,
          closes: 0,
          inbox: { close() { attempt.closes++; } },
        };
        attempts.push(attempt);
        await beforeOpen?.(attempt);
        return attempt.inbox;
      },
    },
  };
}

function selection({ relayId, generationId }, overrides = {}) {
  return { relayId, generationId, senderId: 'e'.repeat(64), senderDeviceId: 'f'.repeat(64),
    envelopeId: '1'.repeat(64), expiresAtMs: 20_000, packetDigest: '2'.repeat(64), ...overrides };
}

async function until(description, check) {
  for (let attempt = 0; attempt < 250; attempt++) {
    if (check()) return;
    await delay(4);
  }
  assert.fail(description);
}

test('retains a serial cursor on the same authenticated connection across equivalent route snapshots', async t => {
  const relay = route(1);
  const pages = [];
  const release = Promise.withResolvers();
  const worker = fixture(t, async input => {
    pages.push(input);
    if (pages.length === 1) {
      await release.promise;
      return { nextCursor: cursor };
    }
    return finished;
  });
  await worker.replaceRoutes([relay.config]);
  try {
    await until('first page did not start', () => pages.length >= 1);
    await worker.replaceRoutes([{ ...relay.config }]);
  } finally {
    release.resolve();
  }
  await until('route did not follow the cursor or restart at the head', () => pages.length >= 3);
  const [first, second, third] = pages;
  assert.deepEqual([first.cursor, second.cursor, third.cursor], [null, cursor, null]);
  assert.deepEqual(first.local, local);
  assert.equal(first.resolvePeer, resolvePeer);
  assert.equal(second.inbox, first.inbox);
  assert.equal(third.inbox, first.inbox);
  assert.equal(relay.attempts.length, 1);
  assert.equal(relay.attempts[0].closes, 0);
});

test('a shared Relay keeps the standby cursor and routes attachment wakes only to the ordinary inbox',
  { timeout: 15_000 }, async t => {
  const primary = route(1), reserve = route(2);
  const pages = [];
  const selections = [];
  const closed = [];
  const selectedAttempts = [];
  // Observe the actual worker handoffs; a count of short polling timers can
  // expire under CI load before a scheduled inbox turn gets CPU time.
  const standbyReady = Promise.withResolvers();
  const selectedPage = Promise.withResolvers();
  const selectedAttempt = Promise.withResolvers();
  const worker = fixture(t, async ({ selected, inbox }) => {
    if (selected) {
      selections.push({ selected, inbox });
      selectedPage.resolve();
    }
    return finished;
  }, { wallTimeMs: () => 1, onSelectedAttempt(stage, code) {
    selectedAttempts.push([stage, code]);
    selectedAttempt.resolve();
    throw new Error('QA observer must not affect inbox work');
  } });
  const qualified = { ...reserve.config, relayId: primary.config.relayId, supportsSelection: false,
    processPage(input) {
      assert.equal(input.selected, undefined);
      pages.push(input);
      if (pages.length === 2) standbyReady.resolve();
      return pages.length === 1 ? { nextCursor: cursor } : finished;
    }, async close(inbox) { await delay(5); inbox.close(); closed.push(inbox); } };
  worker.replaceRoutes([primary.config, qualified]);
  await standbyReady.promise;
  assert.deepEqual(pages.slice(0, 2).map(page => page.cursor), [null, cursor]);
  assert.equal(pages[0].inbox, pages[1].inbox);
  worker.wake(selection(primary.config));
  await selectedPage.promise;
  await selectedAttempt.promise;
  assert.deepEqual(selectedAttempts, [['page', 'empty']]);
  assert.equal(selections[0].inbox, primary.attempts[0].inbox);
  await worker.stop();
  assert.deepEqual(closed, [pages[0].inbox]);
});

test('a replaced Relay keeps its slot until asynchronous mailbox close settles', async t => {
  const retiring = route(1), unaffected = route(2), waiting = route(3);
  const releaseClose = Promise.withResolvers();
  const pages = [];
  let closing = false;
  const worker = fixture(t, async ({ inbox }) => {
    pages.push(inbox);
    return finished;
  });
  const delayedClose = { ...retiring.config, async close(inbox) {
    closing = true;
    worker.replaceRoutes([unaffected.config, waiting.config]);
    await releaseClose.promise;
    inbox.close();
  } };
  try {
    worker.replaceRoutes([delayedClose, unaffected.config]);
    await until('two initial inboxes did not run', () =>
      [retiring, unaffected].every(entry => pages.includes(entry.attempts[0]?.inbox)));
    worker.replaceRoutes([unaffected.config, waiting.config]);
    await until('retired route did not start closing', () => closing);
    const previousTurns = pages.filter(inbox => inbox === unaffected.attempts[0].inbox).length;
    await until('retirement prevented an existing route from taking another turn', () =>
      pages.filter(inbox => inbox === unaffected.attempts[0].inbox).length > previousTurns);
    assert.equal(waiting.attempts.length, 0, 'a third socket cannot open before one of the first two closes');
    assert.equal(unaffected.attempts.length, 1, 'the unaffected route keeps its authenticated mailbox');
  } finally {
    releaseClose.resolve();
  }
  await until('waiter did not start when the closing slot was released', () => waiting.attempts.length === 1);
  assert.equal(retiring.attempts[0].closes, 1);
});

test('a late canceled open retains its slot during async close and shutdown waits for it', async t => {
  const releaseOpen = Promise.withResolvers();
  const releaseClose = Promise.withResolvers();
  const retiring = route(1, () => releaseOpen.promise);
  const unaffected = route(2), waiting = route(3);
  const pages = [];
  let closing = false;
  const worker = fixture(t, async ({ inbox }) => {
    pages.push(inbox);
    return finished;
  });
  const delayedClose = { ...retiring.config, async close(inbox) {
    closing = true;
    await releaseClose.promise;
    inbox.close();
  } };
  let stopped;
  try {
    worker.replaceRoutes([delayedClose, unaffected.config]);
    await until('delayed open and second route did not start', () =>
      retiring.attempts.length === 1 && pages.includes(unaffected.attempts[0]?.inbox));
    worker.replaceRoutes([unaffected.config, waiting.config]);
    assert.equal(retiring.attempts[0].signal.aborted, true);
    releaseOpen.resolve();
    await until('late handle was not closed', () => closing);
    const previousTurns = pages.filter(inbox => inbox === unaffected.attempts[0].inbox).length;
    await until('unaffected route stopped while closing a late handle', () =>
      pages.filter(inbox => inbox === unaffected.attempts[0].inbox).length > previousTurns);
    assert.equal(waiting.attempts.length, 0);
    assert.equal(pages.includes(retiring.attempts[0].inbox), false, 'a canceled mailbox must never be used');
    let didStop = false;
    stopped = worker.stop().then(() => { didStop = true; });
    await delay(10);
    assert.equal(didStop, false);
  } finally {
    releaseOpen.resolve();
    releaseClose.resolve();
  }
  await stopped;
  assert.equal(retiring.attempts[0].closes, 1);
  assert.equal(waiting.attempts.length, 0, 'release must not wake work after shutdown');
});

test('an explicit attachment request advances the next sweep without interrupting a live cursor', async t => {
  const relay = route(1);
  const release = Promise.withResolvers();
  const positions = [];
  const worker = fixture(t, async input => {
    positions.push(input.cursor);
    if (positions.length === 1) {
      await release.promise;
      return { nextCursor: cursor };
    }
    return finished;
  }, { idleDelayMs: 60_000 });
  worker.replaceRoutes([relay.config]);
  try {
    await until('first sweep did not start', () => positions.length === 1);
    worker.wake();
  } finally {
    release.resolve();
  }
  await until('the request waited for the periodic poll', () => positions.length >= 3);
  assert.deepEqual(positions.slice(0, 3), [null, cursor, null]);
  assert.equal(relay.attempts.length, 1);
});

test('an exact attachment gets one turn on its matched Relay, with ordinary cursor work between selections', async t => {
  const relay = route(1);
  const other = route(2);
  const releaseSweep = Promise.withResolvers();
  const releaseSelected = Promise.withResolvers();
  const pages = [];
  const worker = fixture(t, async input => {
    if (input.inbox !== relay.attempts[0]?.inbox) {
      assert.equal(input.selected, undefined);
      return finished;
    }
    pages.push(input);
    if (pages.length === 1) {
      await releaseSweep.promise;
      return { nextCursor: cursor };
    }
    if (pages.length === 2) await releaseSelected.promise;
    return finished;
  }, { wallTimeMs: () => 10_000, idleDelayMs: 60_000 });
  worker.replaceRoutes([relay.config, other.config]);
  try {
    await until('ordinary sweep did not start', () => pages.length === 1);
    const first = selection(relay.config);
    worker.wake(first);
    worker.wake({ ...first });
    releaseSweep.resolve();
    await until('exact selection did not run before the next page', () => pages.length >= 2);
    assert.deepEqual(pages[1].selected, first);
    assert.equal(pages[1].cursor, cursor);
    worker.wake(first);
    const next = selection(relay.config, { envelopeId: '3'.repeat(64) });
    worker.wake(next);
    releaseSelected.resolve();
    await until('two selections displaced or reset the ordinary sweep', () => pages.length >= 4);
    assert.equal(pages[2].selected, undefined);
    assert.equal(pages[2].cursor, cursor);
    assert.deepEqual(pages[3].selected, next);
    assert.equal(relay.attempts.length, 1);
  } finally {
    releaseSweep.resolve();
    releaseSelected.resolve();
  }
});

test('an exact selection expiring during an ordinary page is left to ordinary sweep fallback', async t => {
  const relay = route(1);
  const release = Promise.withResolvers();
  const pages = [];
  let wallAt = 10_000;
  const worker = fixture(t, async input => {
    pages.push(input);
    if (pages.length === 1) await release.promise;
    return finished;
  }, { wallTimeMs: () => wallAt, idleDelayMs: 60_000 });
  worker.replaceRoutes([relay.config]);
  try {
    await until('the original route did not open', () => pages.length === 1);
    worker.wake(selection(relay.config, { expiresAtMs: 10_001 }));
    wallAt++;
  } finally {
    release.resolve();
  }
  await until('ordinary wake did not run after the selection expired', () => pages.length >= 2);
  assert.equal(pages[1].selected, undefined);
  assert.equal(relay.attempts.length, 1);
});

test('changing the enrolled generation drops a queued selection before opening an exact request', async t => {
  const relay = route(1);
  const release = Promise.withResolvers();
  const pages = [];
  const worker = fixture(t, async input => {
    pages.push(input);
    if (pages.length === 1) await release.promise;
    return finished;
  }, { wallTimeMs: () => 10_000, idleDelayMs: 60_000 });
  worker.replaceRoutes([relay.config]);
  try {
    await until('the original route did not open', () => pages.length === 1);
    worker.wake(selection(relay.config));
    worker.replaceRoutes([{ ...relay.config, generationId: '4'.repeat(64) }]);
    assert.equal(pages[0].signal.aborted, true);
  } finally {
    release.resolve();
  }
  await until('ordinary work on the replaced route did not start', () => pages.length >= 2);
  assert.equal(pages[1].selected, undefined);
  assert.equal(pages[1].cursor, null);
  assert.equal(relay.attempts[0].closes, 1);
});

test('a selected failure skips its retry and drops the cursor of its closed connection', async t => {
  const relay = route(1);
  const release = Promise.withResolvers();
  const pages = [];
  const selectedAttempts = [];
  const worker = fixture(t, async input => {
    pages.push(input);
    if (pages.length === 1) {
      await release.promise;
      return { nextCursor: cursor };
    }
    if (input.selected) throw new Error('synthetic exact lookup failure');
    return finished;
  }, { wallTimeMs: () => 10_000, idleDelayMs: 60_000,
    onSelectedAttempt: (stage, code) => selectedAttempts.push([stage, code]) });
  worker.replaceRoutes([relay.config]);
  try {
    await until('ordinary sweep was not active', () => pages.length === 1);
    worker.wake(selection(relay.config));
  } finally {
    release.resolve();
  }
  await until('ordinary sweep did not proceed after exact failure', () => pages.length >= 3);
  assert.ok(pages[1].selected);
  assert.equal(pages[2].selected, undefined);
  assert.equal(pages[2].cursor, null);
  assert.notEqual(pages[2].inbox, pages[1].inbox);
  assert.equal(relay.attempts[0].closes, 1);
  assert.deepEqual(selectedAttempts, [['error', 'Error']]);
});

test('removal aborts a pending open, closes a late handle once, and never restarts the removed route', async t => {
  const release = Promise.withResolvers();
  const relay = route(1, () => release.promise);
  let pages = 0;
  const worker = fixture(t, async () => { pages++; return finished; });
  await worker.replaceRoutes([relay.config]);
  let removed;
  try {
    await until('route did not begin opening', () => relay.attempts.length === 1);
    removed = worker.replaceRoutes([]);
    await until('removal did not abort opening', () => relay.attempts[0].signal.aborted);
  } finally {
    release.resolve();
  }
  await removed;
  await until('route did not close the handle returned after abort', () => relay.attempts[0].closes === 1);
  await delay(15);
  assert.equal(relay.attempts.length, 1);
  assert.equal(relay.attempts[0].closes, 1);
  assert.equal(pages, 0);
});

test('stop aborts an active page and tears down the handle without following its late cursor', async t => {
  const release = Promise.withResolvers();
  const relay = route(1);
  const pages = [];
  const worker = fixture(t, async input => {
    pages.push(input);
    await release.promise;
    return { nextCursor: cursor };
  });
  await worker.replaceRoutes([relay.config]);
  let stopping;
  try {
    await until('route did not start processing', () => pages.length === 1);
    stopping = worker.stop();
    await until('stop did not abort the active page', () => pages[0].signal.aborted);
  } finally {
    release.resolve();
  }
  await stopping;
  await until('stopped worker did not close the handle', () => relay.attempts[0].closes === 1);
  assert.equal(await worker.replaceRoutes([relay.config]), false);
  await delay(15);
  assert.equal(pages.length, 1);
  assert.equal(relay.attempts.length, 1);
  assert.equal(relay.attempts[0].closes, 1);
});

test('a failed cursor page reopens at the head while a second route continues independently', async t => {
  const relay = route(1);
  const healthy = route(2);
  const failedCursors = [];
  const restartedCursors = [];
  let healthyPages = 0;
  const worker = fixture(t, async ({ inbox, cursor: before }) => {
    if (inbox === relay.attempts[0]?.inbox) {
      failedCursors.push(before);
      if (failedCursors.length === 1) return { nextCursor: cursor };
      throw new Error('synthetic discovery page failure');
    }
    if (inbox === relay.attempts[1]?.inbox) restartedCursors.push(before);
    else if (inbox === healthy.attempts[0]?.inbox) healthyPages++;
    return finished;
  });
  await worker.replaceRoutes([relay.config, healthy.config]);
  await until('second route did not progress during retry', () => healthyPages >= 2);
  await until('failed route did not reopen', () => restartedCursors.length > 0);
  assert.deepEqual(failedCursors, [null, cursor]);
  assert.equal(restartedCursors[0], null);
  assert.equal(relay.attempts.length, 2);
  assert.equal(relay.attempts[0].closes, 1);
  assert.equal(healthy.attempts.length, 1);
  assert.equal(healthy.attempts[0].closes, 0);
});

test('at most two routes do work concurrently and another route can start after one is removed', async t => {
  const routes = [route(1), route(2), route(3)];
  const pages = [];
  const release = Promise.withResolvers();
  const worker = fixture(t, async input => {
    pages.push(input);
    await Promise.race([release.promise, new Promise(resolve => {
      if (input.signal.aborted) resolve();
      else input.signal.addEventListener('abort', resolve, { once: true });
    })]);
    return finished;
  });
  await worker.replaceRoutes(routes.map(entry => entry.config));
  try {
    await until('two routes did not enter independent page work', () => pages.length >= 2);
    await delay(15);
    assert.equal(pages.length, 2);
    const running = routes.filter(entry => entry.attempts.some(attempt => pages.some(page => page.inbox === attempt.inbox)));
    assert.equal(running.length, 2);
    const queued = routes.find(entry => !running.includes(entry));
    await worker.replaceRoutes(routes.filter(entry => entry !== running[0]).map(entry => entry.config));
    await until('queued route did not progress when the first was removed',
      () => queued.attempts.some(attempt => pages.some(page => page.inbox === attempt.inbox)));
  } finally {
    release.resolve();
  }
});

test('completed pages reuse idle slots across more than one earlier-sized group of verified Relays', async t => {
  const seen = new Set();
  const pending = [];
  const start = performance.now();
  let timeOffset = 0;
  let peak = 0;
  const routes = Array.from({ length: 32 }, (_, index) => route(index + 1, () => {
    peak = Math.max(peak, routes.flatMap(entry => entry.attempts).filter(attempt => !attempt.closes).length);
    const phase = Promise.withResolvers();
    pending.push(phase);
    return phase.promise;
  }));
  const worker = fixture(t, async ({ inbox }) => {
    seen.add(routes.find(entry => entry.attempts.some(attempt => attempt.inbox === inbox)));
    return finished;
  }, { nowMs: () => Math.floor(performance.now() - start) + timeOffset, idleDelayMs: 300_000 });
  worker.replaceRoutes(routes.map(entry => ({ ...entry.config, expiresAtMs: 500_000 })));
  try {
    for (let count = 2; count <= routes.length; count += 2) {
      await until('a verified cold route never started opening', () => pending.length >= count);
      timeOffset += 9_000;
      pending[count - 2].resolve();
      pending[count - 1].resolve();
    }
    await until('a verified cold route did not get a turn', () => seen.size === routes.length);
    assert.equal(peak, 2);
  } finally {
    const stopping = worker.stop();
    pending.forEach(phase => phase.resolve());
    await stopping;
  }
  assert.ok(routes.flatMap(entry => entry.attempts).every(attempt => attempt.closes === 1));
});

test('busy cursors get a continuation on their own sockets and yield to a waiting Relay after the sweep lease', async t => {
  const routes = [route(1), route(2), route(3)];
  const pages = [[], []];
  let offset = 0;
  const start = performance.now();
  const worker = fixture(t, async ({ inbox, cursor: before }) => {
    const index = routes.findIndex(entry => entry.attempts.some(attempt => attempt.inbox === inbox));
    if (index === 2) return finished;
    pages[index].push(before);
    return { nextCursor: cursor };
  }, { nowMs: () => Math.floor(performance.now() - start) + offset, pageDelayMs: 10 });
  worker.replaceRoutes(routes.map(entry => ({ ...entry.config, expiresAtMs: 120_000 })));
  await until('current cursors did not get continuation turns', () => pages.every(list => list.length >= 2));
  assert.deepEqual(pages.map(list => list.slice(0, 2)), [[null, cursor], [null, cursor]]);
  assert.equal(routes[2].attempts.length, 0);
  assert.ok(routes.slice(0, 2).every(entry => entry.attempts.length === 1));
  offset += 31_000;
  worker.wake();
  await until('a continuing cursor monopolized a socket after its bounded lease', () => routes[2].attempts.length > 0);
  assert.ok(routes.slice(0, 2).some(entry => entry.attempts[0].closes === 1));
});

test('a short-lived cold Relay gets a turn while one busy connection retains its deep cursor', async t => {
  const routes = [route(1), route(2), route(3), route(4)];
  const start = performance.now();
  const ordinary = [];
  const shallow = new Set([routes[2], routes[3]]);
  let peak = 0;
  const worker = fixture(t, async ({ inbox, cursor: before, resolvePeer: peerResolver }) => {
    assert.equal(peerResolver, resolvePeer);
    const route = routes.find(entry => entry.attempts.some(attempt => attempt.inbox === inbox));
    peak = Math.max(peak, routes.flatMap(entry => entry.attempts).filter(attempt => !attempt.closes).length);
    ordinary.push({ route, before, inbox });
    if (shallow.has(route)) return finished;
    return { nextCursor: cursor };
  }, { nowMs: () => Math.floor(performance.now() - start), idleDelayMs: 120_000, pageDelayMs: 12 });
  worker.replaceRoutes(routes.map((entry, index) => ({ ...entry.config, expiresAtMs: index < 2 ? 120_000 : 1500 })));
  await until('two initial active connections did not advance their own cursor',
    () => routes.slice(0, 2).every(entry => ordinary.filter(page => page.route === entry).length >= 2));
  assert.ok(routes.slice(2).every(entry => entry.attempts.length === 0));
  await until('a promptly expiring Relay never took its scheduled turn',
    () => routes.slice(2).every(entry => ordinary.some(page => page.route === entry)));
  await until('the retained cursor did not progress beyond the short rotation quantum',
    () => ordinary.filter(page => page.inbox === routes[0].attempts[0].inbox).length >= 12);
  const retained = ordinary.filter(page => page.route === routes[0]);
  assert.equal(peak, 2);
  assert.equal(routes[0].attempts.length, 1);
  assert.equal(routes[0].attempts[0].closes, 0);
  assert.equal(routes[1].attempts[0].closes, 1);
  assert.equal(retained[0].before, null);
  assert.ok(retained.slice(1).every(page => page.before === cursor));
  assert.ok(ordinary.filter(page => shallow.has(page.route)).every(page => page.before === null));
});

test('an oversized route snapshot revokes existing connections rather than accepting part of the list', async t => {
  const routes = Array.from({ length: snapshotLimit + 1 }, (_, index) => route(index + 1));
  const first = routes[0];
  const worker = fixture(t, async () => finished);
  assert.equal(await worker.replaceRoutes(routes.slice(0, snapshotLimit).map(entry => entry.config)), true);
  await until('a bounded snapshot did not activate the lead route', () => first.attempts.length === 1);
  assert.equal(await worker.replaceRoutes(routes.map(entry => entry.config)), false);
  await until('oversized snapshot did not close the existing connection', () => first.attempts[0].closes === 1);
  await delay(15);
  assert.equal(first.attempts.length, 1);
  assert.equal(routes.at(-1).attempts.length, 0);
});
