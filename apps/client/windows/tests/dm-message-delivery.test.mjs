import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import delivery from '../electron/dm-message-delivery.cjs';
import transactional from '../electron/dm-transactional-state.cjs';
import { bindStandbyPacket } from '../electron/dm-standby-packet.cjs';
import { temporaryTextWireDigest } from '../electron/dm-temporary-text-packet.cjs';

const { encodeDMText, encodeDMReceipt, receiveDMText, acceptDMReceipt, retryDMReceipt, acceptDiscoveredDMEnvelope } = delivery;
const { DMTransactionalState } = transactional;

const address = Object.freeze({
  envelopeId: 'a'.repeat(64),
  senderProfileId: 'b'.repeat(64),
  senderDeviceId: 'c'.repeat(64),
  recipientProfileId: 'd'.repeat(64),
  recipientDeviceId: 'e'.repeat(64)
});
const reverseAddress = {
  envelopeId: address.envelopeId,
  senderProfileId: address.recipientProfileId,
  senderDeviceId: address.recipientDeviceId,
  recipientProfileId: address.senderProfileId,
  recipientDeviceId: address.senderDeviceId,
};
const messageId = 'f'.repeat(64);
const messageText = 'Привет! 🐾';
const messageCiphertext = Buffer.from('synthetic encrypted text packet');
const receiptCiphertext = Buffer.from('synthetic encrypted recipient receipt');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const messageDigest = sha256(messageCiphertext);
const receiptDigest = sha256(receiptCiphertext);

test('typing control uses one protected incoming decrypt and exact saved replay without a message receipt', async () => {
  const receiver = createFixture({ discovered: true, hasOutgoing: false });
  receiver.options.discoveredPlaintext = Buffer.from('{"kind":"friends-typing-control"}');
  let stages = 0;
  let retries = 0;
  let permitted = true;
  const typing = {
    isEstablishedPacket: () => true,
    async stage(tx, target, plaintext, packet, digest) {
      assert.deepEqual(target, address);
      assert.equal(plaintext.toString(), '{"kind":"friends-typing-control"}');
      assert.deepEqual(packet, messageCiphertext);
      assert.equal(digest, messageDigest);
      if (!permitted) throw new Error('typing authority expired');
      stages++;
      await tx.insertState('fixture-typing-stage', address.envelopeId, Buffer.of(1));
      return { kind: 'friends-typing-control', duplicate: false };
    },
    async retry(_tx, target, digest) {
      assert.deepEqual(target, address);
      assert.equal(digest, messageDigest);
      if (!permitted) throw new Error('typing authority expired');
      retries++;
      return { kind: 'friends-typing-control', duplicate: true };
    },
  };
  const receive = (ciphertext = messageCiphertext, handler = typing) => acceptDiscoveredDMEnvelope({
    address, ciphertext, storage: receiver.storage, typing: handler,
  });
  assert.deepEqual(await receive(), { kind: 'friends-typing-control', duplicate: false });
  assert.deepEqual(await receive(), { kind: 'friends-typing-control', duplicate: true });
  assert.equal(stages, 1);
  assert.equal(retries, 1);
  assert.equal(receiver.durable().messageRatchetSteps, 1);
  await assert.rejects(receive(Buffer.from('different encrypted typing packet')), /Conflicting or unavailable typing control/);
  await assert.rejects(receive(messageCiphertext, null), /Conflicting or unavailable typing control/);
  permitted = false;
  await assert.rejects(receive(), /typing authority expired/);
  assert.equal(receiver.durable().messageRatchetSteps, 1);
});

test('typing control and ordinary ratchet both roll back when protected commit fails', async () => {
  const receiver = createFixture({ discovered: true, hasOutgoing: false });
  receiver.options.discoveredPlaintext = Buffer.from('{"kind":"friends-typing-control"}');
  receiver.options.commitError = new Error('injected protected commit failure');
  const typing = { isEstablishedPacket: () => true,
    stage: async () => ({ kind: 'friends-typing-control', duplicate: false }),
    retry: async () => ({ kind: 'friends-typing-control', duplicate: true }) };
  const receive = () => acceptDiscoveredDMEnvelope({ address, ciphertext: messageCiphertext,
    storage: receiver.storage, typing });
  await assert.rejects(receive(), /injected protected commit failure/);
  assert.equal(receiver.durable().messageRatchetSteps, 0);
  receiver.options.commitError = null;
  receiver.options.discoveredPlaintext = Buffer.from('{"kind":"friends-typing-control"}');
  assert.deepEqual(await receive(), { kind: 'friends-typing-control', duplicate: false });
  assert.equal(receiver.durable().messageRatchetSteps, 1);
});

const temporaryScope = { temporaryRoom: { serverId: '4'.repeat(32), authorityId: '5'.repeat(64),
  relayId: '6'.repeat(64), generationId: '7'.repeat(64) }, routeBinding: { digest: '8'.repeat(64), sendRevision: 17, receiveRevision: 18 } };

test('temporary route revocation is checked inside the protected receive transaction', async () => {
  const receiver = createFixture({ discovered: true, hasOutgoing: false });
  receiver.options.discoveredPlaintext = encodeDMText(address, messageId, messageText, undefined, undefined,
    temporaryTextWireDigest(temporaryScope));
  let allowed = false;
  const receive = () => acceptDiscoveredDMEnvelope({ address, ciphertext: messageCiphertext,
    storage: receiver.storage, temporary: temporaryScope, authorizeRoute: async () => allowed });
  await assert.rejects(receive(), /route authority expired/);
  assert.equal(receiver.durable().messageRatchetSteps, 0, 'denial must not consume the Signal ratchet');
  allowed = true;
  assert.equal((await receive()).duplicate, false);
  const steps = receiver.durable().messageRatchetSteps;
  allowed = false;
  await assert.rejects(receive(), /route authority expired/);
  assert.equal(receiver.durable().messageRatchetSteps, steps, 'an old packet cannot retry after revoke');
});

test('temporary text authenticates room generation before first delivery and confines receipt replay', async () => {
  const receiver = createFixture({ discovered: true, hasOutgoing: false });
  const rebound = { ...temporaryScope, temporaryRoom: { ...temporaryScope.temporaryRoom, generationId: '9'.repeat(64) } };
  const receive = temporary => {
    receiver.options.discoveredPlaintext = encodeDMText(address, messageId, messageText, undefined, undefined,
      temporaryTextWireDigest(temporaryScope));
    return acceptDiscoveredDMEnvelope({ address, ciphertext: messageCiphertext, storage: receiver.storage, temporary });
  };
  await assert.rejects(receive(rebound), /text address or format mismatch/);
  await assert.rejects(receive(undefined), /text address or format mismatch/);
  assert.equal((await receive(temporaryScope)).duplicate, false);
  assert.equal((await receive(temporaryScope)).duplicate, true);
  await assert.rejects(receive(rebound), /bound to another Relay/);
  await assert.rejects(receive(undefined), /bound to another Relay/);
  const steps = receiver.durable().messageRatchetSteps;
  await assert.rejects(receiver.receive(), /bound to another Relay/);
  await assert.rejects(receiver.retryReceipt(), /bound to another Relay/);
  assert.equal(receiver.durable().messageRatchetSteps, steps);
  assert.deepEqual(receiver.attemptedReceipts, []);

  const sender = createFixture({ discovered: true, hasOutgoing: true });
  sender.options.discoveredPlaintext = encodeDMReceipt(reverseAddress, messageDigest);
  await assert.rejects(acceptDiscoveredDMEnvelope({ address, ciphertext: messageCiphertext, storage: sender.storage,
    temporary: temporaryScope }), /receipt is bound to another Relay/);
});

test('unscoped receipt acceptance cannot settle a temporary text packet', async () => {
  const sender = createFixture();
  const { temporaryRoom, routeBinding } = temporaryScope;
  const marker = Buffer.alloc(225);
  marker[0] = 5;
  marker.write(address.senderDeviceId + address.recipientDeviceId + routeBinding.digest, 1, 'hex');
  marker.writeBigUInt64BE(BigInt(routeBinding.sendRevision), 97);
  marker.writeBigUInt64BE(BigInt(routeBinding.receiveRevision), 105);
  marker.write(temporaryRoom.serverId + temporaryRoom.authorityId + temporaryRoom.relayId + temporaryRoom.generationId, 113, 'hex');
  await sender.storage.transaction(tx => tx.insertState('dm-native-text-consent',
    [address.senderProfileId, address.recipientProfileId, address.envelopeId].join('.'), marker));
  await assert.rejects(sender.accept(), /bound to another Relay/);
  assert.equal(sender.durable().receiptRatchetSteps, 0);
  assert.equal(sender.durable().outgoing.receiptDigest, null);
});

function createFixture({ discovered = false, hasOutgoing = true, incoming = null, outgoingReceiptDigest = null } = {}) {
  const events = [];
  const attemptedReceipts = [];
  const options = {};
  let durable = {
    incoming,
    markers: new Map(),
    outgoing: hasOutgoing ? { ciphertext: messageCiphertext, receiptDigest: outgoingReceiptDigest } : null,
    messageRatchetSteps: 0,
    receiptRatchetSteps: 0
  };

  function recordCall(name, target, expectedAddress = address) {
    assert.deepEqual(target, expectedAddress);
    events.push(name);
  }

  const storage = {
    async transaction(work) {
      events.push('begin');
      const staged = {
        ...durable,
        markers: new Map(durable.markers),
        outgoing: durable.outgoing && { ...durable.outgoing }
      };
      const tx = {
        async getState(namespace, key) {
          const value = staged.markers.get(namespace + '/' + key);
          return value ? Buffer.from(value) : null;
        },
        async insertState(namespace, key, value) {
          const scoped = namespace + '/' + key;
          assert.ok(!staged.markers.has(scoped));
          staged.markers.set(scoped, Buffer.from(value));
        },
        async getIncoming(target) {
          recordCall('read incoming', target);
          if (staged.incoming === null) return null;
          return { digest: staged.incoming.digest, receipt: Buffer.from(staged.incoming.receipt) };
        },
        async decryptMessage(target, ciphertext) {
          recordCall('decrypt message', target);
          assert.deepEqual(ciphertext, options.discoveredCiphertext ?? messageCiphertext);
          staged.messageRatchetSteps++;
          return options.discoveredPlaintext ?? encodeDMText(address, messageId, messageText);
        },
        async encryptReceipt(target, plaintext) {
          recordCall('encrypt receipt', target);
          assert.deepEqual(plaintext, encodeDMReceipt(address, messageDigest));
          staged.messageRatchetSteps++;
          return Buffer.from(receiptCiphertext);
        },
        async saveIncoming(target, row) {
          recordCall('save incoming', target);
          staged.incoming = { ...row, receipt: Buffer.from(row.receipt) };
          if (options.saveError) throw options.saveError;
          options.afterWrite?.();
        },
        async getOutgoing(target) {
          recordCall('read outgoing', target, discovered ? reverseAddress : address);
          if (staged.outgoing === null) return null;
          return { ...staged.outgoing, ciphertext: Buffer.from(staged.outgoing.ciphertext) };
        },
        async decryptReceipt(target, ciphertext) {
          recordCall('decrypt receipt', target);
          assert.deepEqual(ciphertext, receiptCiphertext);
          staged.receiptRatchetSteps++;
          return options.receiptPlaintext ?? encodeDMReceipt(address, messageDigest);
        },
        async markDelivered(target, digest) {
          recordCall('mark delivered', target, discovered ? reverseAddress : address);
          staged.outgoing.receiptDigest = digest;
          if (options.markError) throw options.markError;
          options.afterWrite?.();
        }
      };
      try {
        const result = await work(tx);
        if (options.beforeCommit) await options.beforeCommit();
        if (options.commitError) throw options.commitError;
        durable = staged;
        events.push('commit');
        return result;
      } catch (error) {
        events.push('rollback');
        throw error;
      }
    }
  };

  const relay = {
    async publishReceipt(target, receipt) {
      recordCall('publish receipt', target);
      assert.deepEqual(durable.incoming?.receipt, receipt);
      attemptedReceipts.push(Buffer.from(receipt));
      if (options.publishError) throw options.publishError;
    },
    async acknowledge(target, digest) {
      recordCall('acknowledge message', target);
      assert.equal(digest, durable.incoming?.digest);
      if (options.ackError) throw options.ackError;
    }
  };

  return {
    events,
    attemptedReceipts,
    options,
    durable: () => durable,
    storage,
    receive: (ciphertext = messageCiphertext) => receiveDMText({ address, ciphertext, storage, relay }),
    accept: (ciphertext = receiptCiphertext) => acceptDMReceipt({ address, ciphertext, storage }),
    discover: (ciphertext = messageCiphertext, signal) => acceptDiscoveredDMEnvelope({ address, ciphertext, storage, signal }),
    retryReceipt: () => retryDMReceipt({ address, storage, relay })
  };
}

test('standby text and receipt must keep their exact authenticated Relay binding', async () => {
  const consent = '1'.repeat(64), another = '2'.repeat(64);
  const lane = digest => ({ digest, verify: () => true });
  const recipient = createFixture({ discovered: true, hasOutgoing: false });
  const receive = (digest, verify) => {
    recipient.options.discoveredPlaintext = encodeDMText(address, messageId, messageText, undefined, consent);
    return acceptDiscoveredDMEnvelope({ address, ciphertext: messageCiphertext, storage: recipient.storage,
      standby: digest && { ...lane(digest), ...(verify && { verify }) } });
  };
  await assert.rejects(receive(undefined), /format mismatch/);
  await assert.rejects(receive(another), /format mismatch/);
  await assert.rejects(receive(consent, () => false), /authority expired/);
  assert.equal(recipient.durable().messageRatchetSteps, 0);
  assert.equal((await receive(consent)).kind, 'text');
  await assert.rejects(receive(undefined), /another Relay/);
  await assert.rejects(receive(another), /another Relay/);
  assert.equal((await receive(consent)).duplicate, true);
  assert.equal(recipient.durable().messageRatchetSteps, 2);

  const sender = createFixture({ discovered: true });
  const ack = digest => acceptDiscoveredDMEnvelope({ address, ciphertext: receiptCiphertext, storage: sender.storage,
    standby: digest && lane(digest) });
  sender.options.discoveredCiphertext = receiptCiphertext;
  sender.options.discoveredPlaintext = encodeDMReceipt(reverseAddress, messageDigest);
  await assert.rejects(ack(consent), /another Relay/);
  assert.equal(sender.durable().outgoing.receiptDigest, null);
  await sender.storage.transaction(tx => bindStandbyPacket(tx, reverseAddress, consent));
  await assert.rejects(ack(undefined), /another Relay/);
  await assert.rejects(ack(another), /another Relay/);
  assert.equal(sender.durable().outgoing.receiptDigest, null);
  assert.equal((await ack(consent)).kind, 'receipt');
  assert.equal(sender.durable().outgoing.receiptDigest, receiptDigest);
});

test('delivery stages plaintext, ratchets and a receipt atomically, then publishes before ACK', async () => {
  const fixture = createFixture();
  let reachCommit, releaseCommit;
  const atCommit = new Promise(resolve => { reachCommit = resolve; });
  const commitAllowed = new Promise(resolve => { releaseCommit = resolve; });
  fixture.options.beforeCommit = async () => {
    reachCommit();
    await commitAllowed;
  };

  const pending = fixture.receive();
  try {
    await Promise.race([atCommit, pending.then(
      () => assert.fail('receive completed before its durable commit was permitted')
    )]);
    assert.equal(fixture.durable().incoming, null);
    assert.equal(fixture.durable().messageRatchetSteps, 0);
    assert.deepEqual(fixture.events, ['begin', 'read incoming', 'decrypt message', 'encrypt receipt', 'save incoming']);
  } finally {
    releaseCommit();
    await pending.catch(() => {});
  }
  assert.deepEqual(await pending, { duplicate: false });
  assert.deepEqual(fixture.durable().incoming, {
    digest: messageDigest, receipt: receiptCiphertext, messageId, text: messageText
  });
  assert.equal(fixture.durable().messageRatchetSteps, 2);
  assert.deepEqual(fixture.events.slice(-3), ['commit', 'publish receipt', 'acknowledge message']);
});

test('receive emits no network effects if staged save or durable commit fails', async t => {
  for (const failure of ['saveError', 'commitError']) {
    await t.test(failure, async () => {
      const fixture = createFixture();
      const error = new Error('synthetic SQLite transaction failure');
      fixture.options[failure] = error;
      await assert.rejects(fixture.receive(), received => received === error);
      assert.deepEqual(fixture.events, ['begin', 'read incoming', 'decrypt message', 'encrypt receipt', 'save incoming', 'rollback']);
      assert.equal(fixture.durable().incoming, null);
      assert.equal(fixture.durable().messageRatchetSteps, 0);
      assert.deepEqual(fixture.attemptedReceipts, []);
    });
  }
});

test('lost receipt publish and failed ACK both retry the committed receipt byte for byte', async () => {
  const fixture = createFixture();
  fixture.options.publishError = new Error('synthetic lost publish result');
  await assert.rejects(fixture.receive(), error => error === fixture.options.publishError);
  assert.deepEqual(fixture.events, [
    'begin', 'read incoming', 'decrypt message', 'encrypt receipt', 'save incoming', 'commit', 'publish receipt'
  ]);
  assert.equal(fixture.durable().incoming.digest, messageDigest);

  fixture.events.length = 0;
  delete fixture.options.publishError;
  fixture.options.ackError = new Error('synthetic lost acknowledgment result');
  await assert.rejects(fixture.receive(), error => error === fixture.options.ackError);
  assert.deepEqual(fixture.events, ['begin', 'read incoming', 'commit', 'publish receipt', 'acknowledge message']);

  fixture.events.length = 0;
  delete fixture.options.ackError;
  assert.deepEqual(await fixture.receive(), { duplicate: true });
  assert.deepEqual(fixture.events, ['begin', 'read incoming', 'commit', 'publish receipt', 'acknowledge message']);
  assert.deepEqual(fixture.attemptedReceipts, [receiptCiphertext, receiptCiphertext, receiptCiphertext]);
  assert.equal(fixture.durable().messageRatchetSteps, 2);
});

test('receipt-only retry republishes the committed bytes without ACK or ratchet work', async () => {
  const fixture = createFixture();
  await assert.rejects(fixture.retryReceipt());
  assert.deepEqual(fixture.events.slice(0, 2), ['begin', 'read incoming']);
  assert.deepEqual(fixture.attemptedReceipts, []);

  fixture.options.publishError = new Error('synthetic lost publish result');
  await assert.rejects(fixture.receive(), error => error === fixture.options.publishError);
  delete fixture.options.publishError;
  fixture.events.length = 0;

  assert.equal(await fixture.retryReceipt(), undefined);
  assert.deepEqual(fixture.events, ['begin', 'read incoming', 'commit', 'publish receipt']);
  assert.deepEqual(fixture.attemptedReceipts, [receiptCiphertext, receiptCiphertext]);
  assert.equal(fixture.durable().messageRatchetSteps, 2);
});

test('different ciphertext for a committed address is rejected before touching the ratchet', async () => {
  const fixture = createFixture();
  await fixture.receive();
  fixture.events.length = 0;
  const conflicting = Buffer.from(messageCiphertext);
  conflicting[0] ^= 1;
  await assert.rejects(fixture.receive(conflicting));
  assert.deepEqual(fixture.events, ['begin', 'read incoming', 'rollback']);
  assert.equal(fixture.durable().incoming.digest, messageDigest);
  assert.equal(fixture.durable().messageRatchetSteps, 2);
  assert.deepEqual(fixture.attemptedReceipts, [receiptCiphertext]);
});

test('a matching receipt records its ciphertext digest and exact replay skips decryption', async () => {
  const fixture = createFixture();
  assert.deepEqual(await fixture.accept(), { duplicate: false });
  assert.deepEqual(fixture.events, ['begin', 'read outgoing', 'decrypt receipt', 'mark delivered', 'commit']);
  assert.equal(fixture.durable().outgoing.receiptDigest, receiptDigest);
  assert.equal(fixture.durable().receiptRatchetSteps, 1);

  fixture.events.length = 0;
  assert.deepEqual(await fixture.accept(), { duplicate: true });
  assert.deepEqual(fixture.events, ['begin', 'read outgoing', 'commit']);
  assert.equal(fixture.durable().receiptRatchetSteps, 1);
});

test('receipt with a different inner address or outgoing digest rolls back decryption', async t => {
  for (const [name, plaintext] of [
    ['inner address', encodeDMReceipt({ ...address, recipientDeviceId: '1'.repeat(64) }, messageDigest)],
    ['outgoing digest', encodeDMReceipt(address, sha256(Buffer.from('different outgoing packet')))]
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture();
      fixture.options.receiptPlaintext = plaintext;
      await assert.rejects(fixture.accept());
      assert.deepEqual(fixture.events, ['begin', 'read outgoing', 'decrypt receipt', 'rollback']);
      assert.equal(fixture.durable().outgoing.receiptDigest, null);
      assert.equal(fixture.durable().receiptRatchetSteps, 0);
    });
  }
});

test('failed delivery write rolls back receipt ratchet state and permits an exact retry', async () => {
  const fixture = createFixture();
  const failure = new Error('synthetic delivery write failure');
  fixture.options.markError = failure;
  await assert.rejects(fixture.accept(), error => error === failure);
  assert.deepEqual(fixture.events, ['begin', 'read outgoing', 'decrypt receipt', 'mark delivered', 'rollback']);
  assert.equal(fixture.durable().outgoing.receiptDigest, null);
  assert.equal(fixture.durable().receiptRatchetSteps, 0);

  delete fixture.options.markError;
  assert.deepEqual(await fixture.accept(), { duplicate: false });
  assert.equal(fixture.durable().outgoing.receiptDigest, receiptDigest);
  assert.equal(fixture.durable().receiptRatchetSteps, 1);
});

test('authenticated discovered text saves inbox and receipt atomically and bypasses crypto on exact replay', async () => {
  const fixture = createFixture({ discovered: true, hasOutgoing: false });
  const expected = { kind: 'text', duplicate: false, receipt: receiptCiphertext };
  fixture.options.commitError = new Error('synthetic discovery commit failure');
  await assert.rejects(fixture.discover(), error => error === fixture.options.commitError);
  assert.equal(fixture.durable().incoming, null);
  assert.equal(fixture.durable().messageRatchetSteps, 0);

  delete fixture.options.commitError;
  fixture.events.length = 0;
  assert.deepEqual(await fixture.discover(), expected);
  assert.deepEqual(fixture.durable().incoming, { digest: messageDigest, receipt: receiptCiphertext, messageId, text: messageText });
  assert.deepEqual(fixture.events.filter(action => /decrypt|encrypt|save|commit/.test(action)), [
    'decrypt message', 'encrypt receipt', 'save incoming', 'commit',
  ]);
  assert.equal(fixture.durable().messageRatchetSteps, 2);
  assert.deepEqual(fixture.attemptedReceipts, []);

  fixture.events.length = 0;
  assert.deepEqual(await fixture.discover(), { ...expected, duplicate: true });
  await assert.rejects(fixture.discover(Buffer.from('different ciphertext for discovered text')));
  assert.ok(!fixture.events.some(action => /decrypt|encrypt|save/.test(action)));
  assert.equal(fixture.durable().messageRatchetSteps, 2);
});

test('authenticated discovered receipts settle only the reverse outgoing address and bypass crypto on exact replay', async () => {
  const fixture = createFixture({ discovered: true });
  fixture.options.discoveredCiphertext = receiptCiphertext;
  fixture.options.discoveredPlaintext = encodeDMReceipt(reverseAddress, messageDigest);
  assert.deepEqual(await fixture.discover(receiptCiphertext), { kind: 'receipt', duplicate: false });
  assert.equal(fixture.durable().outgoing.receiptDigest, receiptDigest);
  assert.equal(fixture.durable().incoming, null);
  assert.equal(fixture.durable().messageRatchetSteps, 1);
  assert.equal(fixture.durable().receiptRatchetSteps, 0);
  assert.deepEqual(fixture.events.filter(action => /decrypt|encrypt|save|delivered|commit/.test(action)), [
    'decrypt message', 'mark delivered', 'commit',
  ]);

  fixture.events.length = 0;
  assert.deepEqual(await fixture.discover(receiptCiphertext), { kind: 'receipt', duplicate: true });
  await assert.rejects(fixture.discover(Buffer.from('different ciphertext for discovered receipt')));
  assert.ok(!fixture.events.some(action => /decrypt|encrypt|delivered/.test(action)));
  assert.equal(fixture.durable().outgoing.receiptDigest, receiptDigest);
  assert.equal(fixture.durable().messageRatchetSteps, 1);
});

test('invalid discovered plaintext and receipts without the exact outbox roll back ratchet work', async t => {
  for (const [name, plaintext, hasOutgoing] of [
    ['malformed', Buffer.from('{'), false],
    ['noncanonical text', Buffer.concat([encodeDMText(address, messageId, messageText), Buffer.from(' ')]), false],
    ['wrong text direction', encodeDMText(reverseAddress, messageId, messageText), false],
    ['text collides with reverse receipt reservation', encodeDMText(address, messageId, messageText), true],
    ['wrong receipt direction', encodeDMReceipt(address, messageDigest), true],
    ['wrong receipt digest', encodeDMReceipt(reverseAddress, receiptDigest), true],
    ['missing outbox', encodeDMReceipt(reverseAddress, messageDigest), false],
  ]) {
    await t.test(name, async () => {
      const fixture = createFixture({ discovered: true, hasOutgoing });
      fixture.options.discoveredPlaintext = plaintext;
      await assert.rejects(fixture.discover());
      assert.deepEqual(fixture.events.filter(action => /decrypt|encrypt|save|delivered|commit|rollback/.test(action)), [
        'decrypt message', 'rollback',
      ]);
      assert.equal(fixture.durable().messageRatchetSteps, 0);
      assert.equal(fixture.durable().incoming, null);
      if (hasOutgoing) assert.equal(fixture.durable().outgoing.receiptDigest, null);
      else assert.equal(fixture.durable().outgoing, null);
    });
  }
});

test('discovery rejects replay when a saved inbox message and settled receipt share an address', async () => {
  const incoming = { digest: messageDigest, receipt: receiptCiphertext, messageId, text: messageText };
  const fixture = createFixture({ discovered: true, incoming, outgoingReceiptDigest: receiptDigest });
  for (const ciphertext of [messageCiphertext, receiptCiphertext]) {
    fixture.events.length = 0;
    await assert.rejects(fixture.discover(ciphertext), /conflict/);
    assert.ok(!fixture.events.some(action => /decrypt|encrypt|save|commit|delivered/.test(action)));
    assert.deepEqual(fixture.durable().incoming, incoming);
    assert.equal(fixture.durable().outgoing.receiptDigest, receiptDigest);
    assert.equal(fixture.durable().messageRatchetSteps, 0);
  }
});

test('cancellation after staging a discovered write rolls back the record and ratchet work', async t => {
  for (const [kind, ciphertext] of [['text', messageCiphertext], ['receipt', receiptCiphertext]]) {
    await t.test(kind, async () => {
      const isReceipt = kind === 'receipt';
      const fixture = createFixture({ discovered: true, hasOutgoing: isReceipt });
      const cancellation = new AbortController();
      fixture.options.afterWrite = () => cancellation.abort();
      if (isReceipt) {
        fixture.options.discoveredCiphertext = receiptCiphertext;
        fixture.options.discoveredPlaintext = encodeDMReceipt(reverseAddress, messageDigest);
      }
      await assert.rejects(fixture.discover(ciphertext, cancellation.signal), { name: 'AbortError' });
      assert.deepEqual(fixture.events.slice(-2), [isReceipt ? 'mark delivered' : 'save incoming', 'rollback']);
      assert.equal(fixture.durable().messageRatchetSteps, 0);
      assert.equal(fixture.durable().incoming, null);
      if (isReceipt) assert.equal(fixture.durable().outgoing.receiptDigest, null);
    });
  }
});

const interactiveReceiptNamespace = 'dm-incoming-interactive-receipt';
const interactiveReceiptKey = [address.envelopeId, address.senderProfileId, address.senderDeviceId,
  address.recipientProfileId, address.recipientDeviceId].join('.');

function interactiveFixture(t) {
  let committed = new Map();
  let pending;
  const failures = {};
  const open = () => new DMTransactionalState({
    begin() { pending = new Map(committed); },
    commit() { committed = pending; pending = undefined; },
    rollback() { pending = undefined; },
    get(key) { return pending.has(key) ? Buffer.from(pending.get(key)) : null; },
    put(key, bytes, insertOnly) {
      if (failures.receiptWrite && key.startsWith(`state.${interactiveReceiptNamespace}.`)) throw failures.receiptWrite;
      if (insertOnly && pending.has(key)) throw new Error('duplicate fixture state');
      pending.set(key, Buffer.from(bytes));
    },
    remove(key) { pending.delete(key); },
    close() {},
  }, address.recipientProfileId);
  let raw = open();
  t.after(() => raw.close());
  const stage = t.mock.fn(async (tx, target, plaintext, packetDigest) => {
    assert.deepEqual(target, address);
    assert.deepEqual(JSON.parse(plaintext), { kind: 'friends-interactive' });
    if (failures.stage) throw failures.stage;
    if (!failures.noReservation) await tx.reserveIncomingInteractive(target, Buffer.from(packetDigest, 'hex'));
    await tx.putState('fixture-event', target.envelopeId, Buffer.of(1));
    return { duplicate: false, historyChanged: true, ...(failures.projection && { projection: failures.projection }) };
  });
  const retry = t.mock.fn(async (_tx, target, saved, packetDigest) => {
    assert.deepEqual(target, address);
    if (!saved.equals(Buffer.from(packetDigest, 'hex'))) throw new Error('fixture interactive packet changed');
    return { duplicate: true, ...(failures.projection && { projection: failures.projection }) };
  });
  const decrypt = t.mock.fn(async (tx, target) => {
    assert.deepEqual(target, address);
    await tx.insertState('fixture-ratchet', 'incoming', Buffer.of(1));
    return Buffer.from('{"kind":"friends-interactive"}');
  });
  const encrypt = t.mock.fn(async (tx, target, plaintext) => {
    assert.deepEqual(target, address);
    assert.deepEqual(plaintext, encodeDMReceipt(target, messageDigest));
    await tx.insertState('fixture-ratchet', 'reverse', Buffer.of(1));
    return Buffer.from(receiptCiphertext);
  });
  const discover = (receipts, ciphertext = messageCiphertext) => {
    const storage = { transaction: work => raw.transaction(tx => work(Object.freeze({ ...tx,
      decryptMessage: (...args) => decrypt(tx, ...args), encryptReceipt: (...args) => encrypt(tx, ...args),
    })), failures.beforeCommit) };
    return acceptDiscoveredDMEnvelope({ address, ciphertext, storage,
      interactive: { stage, retry, ...(receipts !== undefined && { receipts }) } });
  };
  return { failures, discover, stage, retry, decrypt, encrypt,
    read: () => raw.transaction(async tx => ({ interactive: await tx.getIncomingInteractive(address),
      event: await tx.getState('fixture-event', address.envelopeId), receipt: await tx.getState(interactiveReceiptNamespace, interactiveReceiptKey),
      incoming: await tx.getState('fixture-ratchet', 'incoming'), reverse: await tx.getState('fixture-ratchet', 'reverse') })),
    putReceipt: bytes => raw.transaction(tx => tx.putState(interactiveReceiptNamespace, interactiveReceiptKey, bytes)),
    async reopen() { await raw.close(); raw = open(); },
  };
}

test('interactive admission commits one reverse Signal receipt and reuses its exact bytes after reopen', async t => {
  const f = interactiveFixture(t);
  const first = await f.discover(true);
  assert.deepEqual(first, { kind: 'friends-interactive', duplicate: false, historyChanged: true, receipt: receiptCiphertext });
  assert.deepEqual(await f.read(), { interactive: Buffer.from(messageDigest, 'hex'), event: Buffer.of(1), incoming: Buffer.of(1),
    reverse: Buffer.of(1), receipt: Buffer.concat([Buffer.of(1), Buffer.from(messageDigest, 'hex'), receiptCiphertext]) });
  first.receipt.fill(0);
  await f.reopen();
  const replay = await f.discover(true);
  assert.deepEqual(replay, { kind: 'friends-interactive', duplicate: true, receipt: receiptCiphertext });
  assert.equal(f.stage.mock.callCount(), 1);
  assert.equal(f.retry.mock.callCount(), 1);
  assert.equal(f.decrypt.mock.callCount(), 1);
  assert.equal(f.encrypt.mock.callCount(), 1);

  const sender = createFixture();
  assert.deepEqual(await sender.accept(replay.receipt), { duplicate: false });
  assert.equal(sender.durable().outgoing.receiptDigest, receiptDigest);
});

test('interactive conflict or capacity rejection cannot mint a saved receipt', async t => {
  for (const status of ['capacity-incomplete', 'history-conflict']) {
    await t.test(status, async subtest => {
      const f = interactiveFixture(subtest);
      f.failures.projection = { status };
      assert.equal((await f.discover(true)).receiptWithheld, true);
      assert.equal((await f.discover(true)).receiptWithheld, true);
      assert.equal((await f.read()).receipt, null);
      assert.equal(f.encrypt.mock.callCount(), 0);
    });
  }
  const verified = interactiveFixture(t);
  const accepted = await verified.discover(true);
  verified.failures.projection = { status: 'history-conflict' };
  assert.deepEqual((await verified.discover(true)).receipt, accepted.receipt);
  assert.equal(verified.encrypt.mock.callCount(), 1);
});

test('legacy interactive staging leaves no receipt and upgrades only after a validated opted-in retry', async t => {
  const f = interactiveFixture(t);
  assert.deepEqual(await f.discover(undefined), { kind: 'friends-interactive', duplicate: false, historyChanged: true });
  assert.deepEqual(await f.discover('true'), { kind: 'friends-interactive', duplicate: true });
  assert.equal((await f.read()).receipt, null);
  await assert.rejects(f.discover(true, Buffer.from('a different interactive packet')), /packet changed/);
  assert.equal(f.encrypt.mock.callCount(), 0);
  assert.deepEqual(await f.discover(true), { kind: 'friends-interactive', duplicate: true, receipt: receiptCiphertext });
  assert.deepEqual(await f.discover(false), { kind: 'friends-interactive', duplicate: true });
  assert.equal(f.decrypt.mock.callCount(), 1);
  assert.equal(f.encrypt.mock.callCount(), 1);
});

test('interactive receipt write, admission failure or late revocation rolls back the event and both ratchets', async t => {
  for (const kind of ['receiptWrite', 'beforeCommit', 'stage', 'noReservation']) {
    await t.test(kind, async subtest => {
      const f = interactiveFixture(subtest);
      const stopped = new Error('fixture transaction stopped');
      f.failures[kind] = kind === 'beforeCommit' ? () => { throw stopped; } : stopped;
      await assert.rejects(f.discover(true), kind === 'noReservation' ? /Missing protected interactive DM admission/ : stopped);
      assert.deepEqual(await f.read(), { event: null, interactive: null, receipt: null, incoming: null, reverse: null });
      assert.equal(f.encrypt.mock.callCount(), ['stage', 'noReservation'].includes(kind) ? 0 : 1);
      delete f.failures[kind];
      assert.deepEqual((await f.discover(true)).receipt, receiptCiphertext);
    });
  }
});

test('malformed, mismatched and orphaned interactive receipts never mint replacement bytes', async t => {
  for (const [name, bytes, alreadyAdmitted] of [
    ['unknown version', Buffer.concat([Buffer.of(2), Buffer.from(messageDigest, 'hex'), receiptCiphertext]), true],
    ['missing ciphertext', Buffer.concat([Buffer.of(1), Buffer.from(messageDigest, 'hex')]), true],
    ['different digest', Buffer.concat([Buffer.of(1), Buffer.from(receiptDigest, 'hex'), receiptCiphertext]), true],
    ['oversized ciphertext', Buffer.concat([Buffer.of(1), Buffer.from(messageDigest, 'hex'), Buffer.alloc(256 * 1024 + 1)]), true],
    ['orphaned receipt', Buffer.concat([Buffer.of(1), Buffer.from(messageDigest, 'hex'), receiptCiphertext]), false],
  ]) {
    await t.test(name, async subtest => {
      const f = interactiveFixture(subtest);
      if (alreadyAdmitted) await f.discover(undefined);
      await f.putReceipt(bytes);
      await assert.rejects(f.discover(true), /Invalid protected interactive DM receipt/);
      const state = await f.read();
      assert.deepEqual(state.receipt, bytes);
      assert.equal(state.reverse, null);
      assert.deepEqual(state.event, alreadyAdmitted ? Buffer.of(1) : null);
      assert.equal(f.encrypt.mock.callCount(), 0);
    });
  }
});
