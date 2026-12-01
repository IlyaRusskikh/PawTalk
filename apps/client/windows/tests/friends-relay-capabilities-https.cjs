'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const tls = require('node:tls');
const { probeFriendsRelayCapabilities } = require('../electron/friends-relay-capabilities.cjs');

const features = ['mailbox', 'direct-consent-issue', 'consent-signal-identity', 'consent-prekey', 'consent-receipt'];

async function main() {
  const { base, route, compatible, candidateConsent = false } = JSON.parse(readFileSync(0, 'utf8'));
  const target = new URL(base);
  assert.equal(base, target.origin);
  assert.equal(target.protocol, 'https:');
  assert.equal(target.hostname, '127.0.0.1');
  assert.ok(target.port);
  assert.equal(typeof compatible, 'boolean');
  assert.equal(typeof candidateConsent, 'boolean');

  let dials = 0;
  const result = await probeFriendsRelayCapabilities({ route, signal: AbortSignal.timeout(6000), requireCurrent: () => true,
    async openTLS(origin, fingerprint, { signal }) {
      assert.equal(origin, route.origin);
      assert.equal(fingerprint, route.tlsFingerprint);
      dials++;
      const socket = tls.connect({ host: target.hostname, port: Number(target.port), rejectUnauthorized: false, minVersion: 'TLSv1.3', signal });
      try {
        await once(socket, 'secureConnect');
        return { socket, origin };
      } catch (error) {
        socket.destroy();
        throw error;
      }
    },
  });
  assert.equal(dials, 1);
  assert.deepEqual(result, compatible ? { route, version: 1, features, ...(candidateConsent && { candidateConsent: true }) } : null);
  console.log('PASS Friends Relay precredential capability ' + (compatible ? 'compatible' : 'unavailable'));
}

main().catch(error => { console.error(error); process.exitCode = 1; });
