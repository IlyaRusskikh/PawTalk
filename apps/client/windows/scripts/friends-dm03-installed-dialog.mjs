import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const english = require('../../../../shared/en.json');
const { permanentOwnDevicePairDigest } = require('../electron/friends-permanent-own-device-pair.cjs');

// Only these installed IPC operations use a generic Confirm button. Bind the
// dialog to the exact operation, peer and available reviewed data.
export function dm03DialogReview({ name, args }) {
  const [, peerDeviceId, , peerId] = args;
  let title;
  let ids;
  if (name === 'signPersistentOwnDeviceTransportVote') {
    title = 'Подтвердить транспорт для переноса данных';
    const terms = JSON.parse(args[3]);
    assert.equal(terms.category, 'content-transfer-v2');
    assert.ok(terms.deviceIds.includes(peerDeviceId));
    ids = [...terms.deviceIds, terms.relayId, terms.generationId, permanentOwnDevicePairDigest(terms)];
  } else if (name === 'signPersistentOwnDeviceContentVote') {
    title = 'Разрешить перенос данных своему устройству';
    ids = [peerDeviceId, peerId];
  } else if (name === 'queuePersistentOwnTextTransfer') {
    assert.ok(['sender', 'recipient'].includes(args[5]));
    title = args[5] === 'sender' ? 'Передать текстовую историю своему устройству' :
      'Принять текстовую историю со своего устройства';
    ids = [peerDeviceId, peerId];
  } else {
    return null;
  }
  assert.ok(english[title]);
  for (const id of ids) assert.match(id, /^[a-f0-9]{64}$/u);
  return { title, englishTitle: english[title], ids };
}
