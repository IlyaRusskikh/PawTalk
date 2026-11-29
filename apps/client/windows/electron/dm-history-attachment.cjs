'use strict';

const { maxFileBytes } = require('./friends-file-crypto.cjs');

function projectHistoryAttachment(value) {
  const { name, bytes, mediaType, kind } = value ?? {};
  if (typeof name !== 'string' || !name.trim() || name === '.' || name === '..' || Buffer.byteLength(name) > 255 ||
      /[\/\\\x00-\x1f\x7f]/u.test(name) || Buffer.from(name).toString('utf8') !== name ||
      !Number.isSafeInteger(bytes) || Object.is(bytes, -0) || bytes < 0 || bytes > maxFileBytes ||
      typeof mediaType !== 'string' || mediaType.length > 128 || !/^[a-z0-9][a-z0-9.+_-]*\/[a-z0-9][a-z0-9.+_-]*$/.test(mediaType) ||
      !['file', 'image', 'video', 'voice'].includes(kind)) throw new Error('Invalid Friends history attachment');
  return { name, bytes, mediaType, kind };
}

function projectFileManifest(manifest) {
  const { originalName: name, plaintextBytes: bytes, mediaType, kind } = manifest.file;
  return projectHistoryAttachment({ name, bytes, mediaType, kind });
}

module.exports = { projectHistoryAttachment, projectFileManifest };
