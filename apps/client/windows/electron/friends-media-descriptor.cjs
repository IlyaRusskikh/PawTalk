'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');

function outgoingFriendsMediaDescriptor(manifest) {
  const { ciphertextBytes, ciphertextDigest } = manifest;
  return { name: `${manifest.file.fileId}.sealed`, ciphertextBytes, ciphertextDigest };
}

function receivedFriendsMediaDescriptor(input, manifest) {
  const address = copyDMAddress(input);
  const { file, ciphertextBytes, ciphertextDigest } = manifest;
  if (file.originProfileId !== address.senderProfileId || file.originDeviceId !== address.senderDeviceId ||
      file.peerProfileId !== address.recipientProfileId) {
    throw Object.assign(new Error('Received Friends file failed verification'), { code: 'DM_FILE_RECEIVED_INTEGRITY' });
  }
  const name = createHash('sha256').update('pawtalk-friends-received-file-v1\0')
    .update(address.recipientProfileId + address.recipientDeviceId + address.senderProfileId + address.senderDeviceId +
      file.messageId + file.fileId).digest('hex');
  return { name: `received-${name}.sealed`, ciphertextBytes, ciphertextDigest };
}

module.exports = { outgoingFriendsMediaDescriptor, receivedFriendsMediaDescriptor };
