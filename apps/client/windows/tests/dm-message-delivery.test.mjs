import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import delivery from '../electron/dm-message-delivery.cjs';

const { encodeDMText, encodeDMReceipt, receiveDMText, acceptDMReceipt, retryDMReceipt } = delivery;

const address = Object.freeze({
  envelopeId: 'a'.repeat(64),
  senderProfileId: 'b'.repeat(64),
  senderDeviceId: 'c'.repeat(64),
  recipientProfileId: 'd'.repeat(64),
  recipientDeviceId: 'e'.repeat(64)
});
const messageId = 'f'.repeat(64);
const messageText = 'Привет! 🐾';
const messageCiphertext = Buffer.from('synthetic encrypted text packet');
const receiptCiphertext = Buffer.from('synthetic encrypted recipient receipt');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const messageDigest = sha256(messageCiphertext);
const receiptDigest = sha256(receiptCiphertext);

function createFixture() {
  const events = [];
  const attemptedReceipts = [];
  const options = {};
  let durable = {
    incoming: null,
    outgoing: { ciphertext: messageCiphertext, receiptDigest: null },
    messageRatchetSteps: 0,
    receiptRatchetSteps: 0
  };

  function recordCall(name, expectedAddress) {
    assert.deepEqual(expectedAddress, address);
    events.push(name);
  }

  const storage = {
    async transaction(work) {
      events.push('begin');
      const staged = {
        ...durable,
        outgoing: { ...durable.outgoing }
      };
      const tx = {
        async getIncoming(target) {
          recordCall('read incoming', target);
          if (staged.incoming === null) return null;
          return { digest: staged.incoming.digest, receipt: Buffer.from(staged.incoming.receipt) };
        },
        async decryptMessage(target, ciphertext) {
          recordCall('decrypt message', target);
          assert.deepEqual(ciphertext, messageCiphertext);
          staged.messageRatchetSteps++;
          return encodeDMText(address, messageId, messageText);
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
        },
        async getOutgoing(target) {
          recordCall('read outgoing', target);
          return { ...staged.outgoing, ciphertext: Buffer.from(staged.outgoing.ciphertext) };
        },
        async decryptReceipt(target, ciphertext) {
          recordCall('decrypt receipt', target);
          assert.deepEqual(ciphertext, receiptCiphertext);
          staged.receiptRatchetSteps++;
          return options.receiptPlaintext ?? encodeDMReceipt(address, messageDigest);
        },
        async markDelivered(target, digest) {
          recordCall('mark delivered', target);
          staged.outgoing.receiptDigest = digest;
          if (options.markError) throw options.markError;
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
    receive: (ciphertext = messageCiphertext) => receiveDMText({ address, ciphertext, storage, relay }),
    accept: (ciphertext = receiptCiphertext) => acceptDMReceipt({ address, ciphertext, storage }),
    retryReceipt: () => retryDMReceipt({ address, storage, relay })
  };
}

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
