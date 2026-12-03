'use strict';

const { openExplicitLANRelayTLS } = require('./dm-relay-connection.cjs');
const { readExplicitLANRelayOrigin } = require('./friends-local-relay-policy.cjs');

// Reuse the caller's exact authority before dialing and before returning the
// socket to a mailbox. The authority gate is free while the handshake waits.
function createTemporaryRelayDial({ route, requireCurrent, withCurrent, openTLS = openExplicitLANRelayTLS }) {
  const { origin, tlsFingerprint } = route ?? {};
  if (!readExplicitLANRelayOrigin(origin) || typeof tlsFingerprint !== 'string' ||
      !/^[a-f0-9]{64}(?![\s\S])/.test(tlsFingerprint) || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function' || typeof openTLS !== 'function') throw new TypeError('Invalid temporary Relay authority');

  return async (requestedOrigin, requestedPin, { signal } = {}) => {
    const live = () => !signal?.aborted && requireCurrent() === true;
    const denied = () => new Error('Temporary Relay authority unavailable');
    if (requestedOrigin !== origin || requestedPin !== tlsFingerprint || !live()) throw denied();
    let active = true;
    let pending;
    let opened;
    try {
      try {
        await withCurrent(() => {
          if (!active || pending || !live()) return;
          pending = openTLS(origin, tlsFingerprint, { signal });
          Promise.resolve(pending).catch(() => {});
        });
      } finally {
        active = false;
      }
      if (!pending) throw denied();
      opened = await pending;
      let verified = false;
      await withCurrent(() => { verified = live(); });
      if (!verified || !live()) throw denied();
      return opened;
    } catch (error) {
      if (pending && !opened) opened = await Promise.resolve(pending).catch(() => null);
      opened?.socket?.destroy();
      throw error;
    }
  };
}

module.exports = { createTemporaryRelayDial };
