const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { PassThrough } = require('node:stream');
const { test } = require('node:test');
const { inspectIssuedCodeResponse } = require('./b38-friendship-proof.cjs');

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
