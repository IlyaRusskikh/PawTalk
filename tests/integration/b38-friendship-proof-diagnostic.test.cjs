const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');
const { consentIssueWindow, inspectIssuedCodeResponse, hostPaused, waitForHostSuccessor } = require('./b38-friendship-proof.cjs');

test('consent issue diagnosis distinguishes challenge, request and route deadlines without identifiers', () => {
  assert.deepEqual(consentIssueWindow({ challengeExpiresAtMs: 12000, routeExpiresAtMs: 30000 },
    18000, 13000), { challengeRemainingMs: -1000, requestRemainingMs: 5000,
    routeRemainingMs: 17000 });
  assert.throws(() => consentIssueWindow({ challengeExpiresAtMs: 12000 }, 18000, 13000), /invalid/);
});

test('route retry waits for a new exact Host successor and rejects invalid or unchanged proof', async () => {
  assert.equal(hostPaused({ code: 'DM_RELAY_MAILBOX_BUSY' }), true);
  assert.equal(hostPaused({ code: 'DM_RELAY_MAILBOX_UNAVAILABLE' }), true);
  assert.equal(hostPaused({ code: 'DM_RELAY_MAILBOX_PROTOCOL' }), false);
  const seen = [];
  let step = 0;
  const observe = (_input, afterRevision) => {
    seen.push(afterRevision);
    return ++step === 3 ? { status: 'ready', revision: 8 } : { status: 'pending' };
  };
  assert.equal(await waitForHostSuccessor({}, 7, 100, observe, async ms => {
    assert.equal(ms, 250);
  }, () => 0), 8);
  assert.deepEqual(seen, [7, 7, 7]);
  await assert.rejects(waitForHostSuccessor({}, 7, 100,
    () => ({ status: 'invalid' }), async () => {}, () => 0), /untrusted/);
  await assert.rejects(waitForHostSuccessor({}, 7, 100,
    () => ({ status: 'pending' }), async () => {}, () => 100), /did not qualify/);
});

test('issue-code diagnostic reports only safe response metadata', async () => {
  const original = https.request;
  const secret = Buffer.alloc(32, 7).toString('base64url');
  https.request = (_options, callback) => {
    const request = new EventEmitter();
    request.end = body => {
      assert.equal(JSON.parse(body).op, 'issueFriendCode');
      const response = new PassThrough();
      response.statusCode = 200;
      response.headers = { 'content-type': 'application/json' };
      callback(response);
      response.end(JSON.stringify({ friendCode: secret, expiresAtMs: 12345, extra: true }));
    };
    return request;
  };
  try {
    await assert.rejects(inspectIssuedCodeResponse(() => new Promise((resolve, reject) => {
      https.request({}, response => response.once('end', () => reject(new Error('Relay mailbox protocol'))))
        .end(JSON.stringify({ op: 'issueFriendCode', codeId: 'test' }));
    })), error => {
      assert.match(error.message, /"status":200/);
      assert.match(error.message, /"keys":\["expiresAtMs","extra","friendCode"\]/);
      assert.match(error.message, /"codeLength":43/);
      assert.doesNotMatch(error.message, new RegExp(secret));
      return true;
    });
    assert.equal(typeof https.request, 'function');
  } finally { https.request = original; }
});
