'use strict';

const { exactScope, exactBaseScope } = require('./dm-typing-mutual-control.cjs');

// One foreground conversation may use two independently confirmed isolated
// sessions. The send and receive directions must share the exact bilateral
// route, while their session IDs and qualification digests remain independent.
async function openTypingCompositePair({ openSend, openReceive, requireCurrent,
  expectedSendBase, expectedReceiveBase }) {
  if (typeof openSend !== 'function' || typeof openReceive !== 'function' ||
      typeof requireCurrent !== 'function' || requireCurrent() !== true) {
    throw new Error('Typing pair authority unavailable');
  }
  let send;
  let receive;
  let closed = false;
  const sendBase = expectedSendBase && exactBaseScope(expectedSendBase);
  const receiveBase = expectedReceiveBase && exactBaseScope(expectedReceiveBase);
  const valid = () => !closed && requireCurrent() === true && (send || receive) &&
    (!send || send.requireCurrent?.() === true) && (!receive || receive.requireCurrent?.() === true);
  function close() {
    if (closed) return;
    closed = true;
    try { receive?.close?.(); } finally { send?.close?.(); }
  }
  try {
    send = await openSend();
    if (send && (requireCurrent() !== true || send.direction !== 'send' ||
        send.requireCurrent?.() !== true)) throw new Error('Typing send direction unavailable');
    const outward = send && exactScope(send.scope);
    receive = await openReceive();
    if (receive && (receive.direction !== 'receive' || receive.requireCurrent?.() !== true)) {
      throw new Error('Typing receive direction unavailable');
    }
    const inward = receive && exactScope(receive.scope);
    const base = scope => scope && Object.fromEntries(Object.entries(scope).filter(([key]) => key !== 'sessionId'));
    if (!valid() || (outward && (!sendBase || JSON.stringify(base(outward)) !== JSON.stringify(sendBase))) ||
        (inward && (!receiveBase || JSON.stringify(base(inward)) !== JSON.stringify(receiveBase))) ||
        (outward && inward && (outward.senderProfileId !== inward.recipientProfileId ||
        outward.senderDeviceId !== inward.recipientDeviceId ||
        outward.recipientProfileId !== inward.senderProfileId ||
        outward.recipientDeviceId !== inward.senderDeviceId ||
        outward.conversationId !== inward.conversationId ||
        outward.relayId !== inward.relayId || outward.generationId !== inward.generationId))) {
      throw new Error('Typing directions changed');
    }
    return Object.freeze({ requireCurrent: valid, canSend: Boolean(send), canReceive: Boolean(receive),
      async publish() {
        if (!valid() || !send) throw new Error('Typing pair authority expired');
        const result = await send.publish();
        if (!valid() || !send) throw new Error('Typing pair authority expired');
        return result;
      },
      async receiveOnce() {
        if (!valid() || !receive) throw new Error('Typing pair authority expired');
        const result = await receive.receiveOnce();
        if (!valid() || !receive) throw new Error('Typing pair authority expired');
        return result;
      },
      close });
  } catch (error) {
    close();
    throw error;
  }
}

module.exports = { openTypingCompositePair };
