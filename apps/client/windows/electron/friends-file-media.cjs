'use strict';

const { maxFileBytes } = require('./friends-file-crypto.cjs');

const maxVoiceBytes = 1_900_000;
const maxHeaderBytes = 64 * 1024;
const voiceMedia = ['audio/webm', 'audio/ogg'];

function hasMP4Brand(prefix) {
  if (prefix.length < 16 || prefix.toString('latin1', 4, 8) !== 'ftyp') return false;
  const boxSize = prefix.readUInt32BE(0);
  if (boxSize < 16 || boxSize > prefix.length || boxSize % 4 !== 0) return false;
  if (prefix.toString('latin1', 8, 11) === 'mp4') return true;
  for (let offset = 16; offset < boxSize; offset += 4) {
    if (prefix.toString('latin1', offset, offset + 3) === 'mp4') return true;
  }
  return false;
}

function ebmlWidth(firstByte) {
  return firstByte ? Math.clz32(firstByte) - 23 : 0;
}

function readEbmlBounds(bytes, offset, limit, allowUnknown = false) {
  const width = ebmlWidth(bytes[offset]);
  if (width === 0 || offset + width > limit) return null;
  const data = offset + width;
  const marker = 1 << (8 - width);
  const first = bytes[offset] - marker;
  if (first === marker - 1 && bytes.subarray(offset + 1, data).every(value => value === 255)) {
    return allowUnknown ? { data, end: limit } : null;
  }
  let size = first;
  for (let cursor = offset + 1; cursor < data; cursor++) {
    size = size * 256 + bytes[cursor];
    if (size > limit - data) return null;
  }
  return size <= limit - data ? { data, end: data + size } : null;
}

function readEbmlElement(bytes, offset, limit, allowUnknown = false) {
  const width = ebmlWidth(bytes[offset]);
  if (width === 0 || width > 4 || offset + width >= limit) return null;
  const bounds = readEbmlBounds(bytes, offset + width, limit, allowUnknown);
  return bounds && { id: bytes.readUIntBE(offset, width), ...bounds };
}

function hasWebMDocType(bytes) {
  if (bytes.length < 12) return false;
  const header = readEbmlElement(bytes, 0, bytes.length);
  if (header?.id !== 0x1a45dfa3) return false;
  let matched = false;
  for (let offset = header.data; offset < header.end;) {
    const element = readEbmlElement(bytes, offset, header.end);
    if (!element) return false;
    if (element.id === 0x4282) {
      if (matched || element.end - element.data !== 4 || bytes.toString('latin1', element.data, element.end) !== 'webm') return false;
      matched = true;
    }
    offset = element.end;
  }
  return matched;
}

function readWebMTrack(bytes, track) {
  let type;
  let codec;
  for (let offset = track.data; offset < track.end;) {
    const element = readEbmlElement(bytes, offset, track.end);
    if (!element) return null;
    if (element.id === 0x83) {
      if (type !== undefined || element.end - element.data !== 1) return null;
      type = bytes[element.data];
    } else if (element.id === 0x86) {
      if (codec !== undefined || element.end - element.data > 32) return null;
      codec = bytes.toString('latin1', element.data, element.end);
    }
    offset = element.end;
  }
  return { type, codec };
}

function readWebMTracks(bytes) {
  if (!hasWebMDocType(bytes.subarray(0, maxHeaderBytes))) return null;
  const header = readEbmlElement(bytes, 0, bytes.length);
  const segment = readEbmlElement(bytes, header.end, bytes.length, true);
  if (segment?.id !== 0x18538067) return null;
  const limit = Math.min(segment.end, maxHeaderBytes);
  for (let offset = segment.data; offset < limit;) {
    const element = readEbmlElement(bytes, offset, limit);
    if (!element || element.id === 0x1f43b675) return null;
    if (element.id === 0x1654ae6b) return element;
    offset = element.end;
  }
  return null;
}

function hasWebMVoiceHeader(bytes) {
  const tracks = readWebMTracks(bytes);
  if (!tracks) return false;
  const track = readEbmlElement(bytes, tracks.data, tracks.end);
  if (track?.id !== 0xae || track.end !== tracks.end) return false;
  const header = readWebMTrack(bytes, track);
  return header?.type === 2 && header.codec === 'A_OPUS';
}

function hasWebMVideoTrack(bytes) {
  const tracks = readWebMTracks(bytes);
  if (!tracks) return false;
  for (let offset = tracks.data; offset < tracks.end;) {
    const track = readEbmlElement(bytes, offset, tracks.end);
    if (!track) return false;
    if (track.id === 0xae) {
      const header = readWebMTrack(bytes, track);
      if (!header) return false;
      if (header.type === 1) return true;
    }
    offset = track.end;
  }
  return false;
}

function hasOggOpusHeader(bytes) {
  return bytes.length > 47 && bytes.toString('latin1', 0, 4) === 'OggS' && bytes[4] === 0 && bytes[5] === 2 &&
    bytes.readUInt32LE(18) === 0 && bytes[26] === 1 && bytes[27] === 19 &&
    bytes.toString('latin1', 28, 36) === 'OpusHead' && bytes[36] === 1 && [1, 2].includes(bytes[37]) && bytes[46] === 0;
}

function isFriendsVoiceMedia(value) {
  return voiceMedia.includes(value);
}

// Check the audio container and codec declaration. The sandboxed media
// decoder still determines whether the authenticated stream can be played.
function isFriendsVoiceFile(bytes, mediaType) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > maxVoiceBytes) return false;
  if (mediaType === 'audio/webm') return hasWebMVoiceHeader(bytes);
  if (mediaType === 'audio/ogg') return hasOggOpusHeader(bytes);
  return false;
}

function isFriendsVideoMedia(value) {
  return value === 'video/mp4' || value === 'video/webm';
}

// Check the container declaration and require a video track in WebM.
// The sandboxed media decoder determines whether the stream can be played.
function isFriendsVideoFile(bytes, mediaType) {
  if (!Buffer.isBuffer(bytes) || bytes.length > maxFileBytes) return false;
  const prefix = bytes.subarray(0, maxHeaderBytes);
  if (mediaType === 'video/mp4') return hasMP4Brand(prefix);
  if (mediaType === 'video/webm') return hasWebMVideoTrack(bytes);
  return false;
}

module.exports = { hasMP4Brand, hasWebMDocType, isFriendsVideoFile, isFriendsVideoMedia, isFriendsVoiceFile, isFriendsVoiceMedia, maxVoiceBytes };
