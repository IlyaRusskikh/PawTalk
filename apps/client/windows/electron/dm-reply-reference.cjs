'use strict';

const idPattern = /^[a-f0-9]{64}$/;

function readDMReplyReference(value, ownMessageId) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Reflect.ownKeys(value).length !== 2 ||
      !Object.hasOwn(value, 'messageId') || !Object.hasOwn(value, 'author')) throw new Error('Invalid DM reply reference');
  const { messageId, author } = value;
  if (typeof messageId !== 'string' || !idPattern.test(messageId) || (author !== 'sender' && author !== 'recipient') ||
      (author === 'sender' && messageId === ownMessageId)) throw new Error('Invalid DM reply reference');
  return { messageId, author };
}

function encodeStoredReplyReference(reference, ownMessageId) {
  if (reference === undefined) return null;
  const { messageId, author } = readDMReplyReference(reference, ownMessageId);
  return Buffer.concat([Buffer.of(author === 'sender' ? 0 : 1), Buffer.from(messageId, 'hex')]);
}

function decodeStoredReplyReference(record, ownMessageId, outgoing) {
  if (!Buffer.isBuffer(record) || record.length !== 33 || record[0] > 1) throw new Error('Invalid DM reply record');
  const author = record[0] === 0 ? 'sender' : 'recipient';
  const { messageId } = readDMReplyReference({ messageId: record.toString('hex', 1), author }, ownMessageId);
  return { messageId, direction: outgoing === (author === 'sender') ? 'outgoing' : 'incoming' };
}

module.exports = { readDMReplyReference, encodeStoredReplyReference, decodeStoredReplyReference };
