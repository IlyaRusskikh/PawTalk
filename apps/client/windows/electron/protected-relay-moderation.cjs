const { randomBytes } = require('node:crypto');
const { relayOperatorIntentMs } = require('./protected-relay-operator.cjs');

function createProtectedRelayModeration(client, clock = Date.now) {
  const reviews = new WeakMap();
  async function prepare(connection, offer, current) {
    reviews.delete(connection);
    if (!current()) return undefined;
    const pending = {};
    reviews.set(connection, pending);
    const live = () => current() && reviews.get(connection) === pending;
    try {
      const { access, profile } = await client.readProtectedRelayModerationOffer(connection, offer, live);
      if (!live()) return undefined;
      const openedAt = clock();
      const validUntilMs = Math.min(connection.expiresAt, openedAt + relayOperatorIntentMs);
      if (validUntilMs <= openedAt) return undefined;
      const previewId = randomBytes(16).toString('hex');
      pending.review = { kind: 'ban', profileId: profile.profileId, expectedBanRevision: profile.banRevision,
        access, openedAt, validUntilMs };
      pending.previewId = previewId;
      return { previewId };
    } catch {
      // The Community ban is durable even if the optional Relay offer fails.
      return undefined;
    } finally {
      if (reviews.get(connection) === pending && !pending.review) reviews.delete(connection);
    }
  }

  async function confirm(connection, previewId, current) {
    const pending = reviews.get(connection);
    const now = clock();
    if (!pending?.review || pending.previewId !== previewId || !current() || now < pending.review.openedAt ||
        now >= pending.review.validUntilMs) {
      throw Object.assign(Error('RELAY_PREVIEW_EXPIRED'), { code: 'RELAY_PREVIEW_EXPIRED', local: true });
    }
    const review = pending.review;
    delete pending.review;
    try {
      await client.changeProtectedRelayOperator(connection, review, () => current() && reviews.get(connection) === pending);
      return true;
    } finally {
      if (reviews.get(connection) === pending) reviews.delete(connection);
    }
  }

  function discard(connection, previewId) {
    if (reviews.get(connection)?.previewId === previewId) reviews.delete(connection);
  }
  return { prepare, confirm, discard };
}

module.exports = { createProtectedRelayModeration };
