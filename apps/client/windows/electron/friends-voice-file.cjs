'use strict';

const maxVoiceBytes = 1_900_000;
const maxHeaderBytes = 64 * 1024;
const voiceMedia = ['audio/webm', 'audio/ogg'];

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

function webMVoiceTrack(bytes, track) {
  let audio;
  let opus;
  for (let offset = track.data; offset < track.end;) {
    const element = readEbmlElement(bytes, offset, track.end);
    if (!element) return false;
    const value = bytes.subarray(element.data, element.end);
    if (element.id === 0x83) {
      if (audio !== undefined) return false;
      audio = value.length === 1 && value[0] === 2;
    } else if (element.id === 0x86) {
      if (opus !== undefined) return false;
      opus = value.toString('latin1') === 'A_OPUS';
    }
    offset = element.end;
  }
  return audio === true && opus === true;
}

function hasWebMVoiceHeader(bytes) {
  if (!hasWebMDocType(bytes)) return false;
  const header = readEbmlElement(bytes, 0, bytes.length);
  const segment = readEbmlElement(bytes, header.end, bytes.length, true);
  if (segment?.id !== 0x18538067) return false;
  const limit = Math.min(segment.end, maxHeaderBytes);
  for (let offset = segment.data; offset < limit;) {
    const element = readEbmlElement(bytes, offset, limit);
    if (!element || element.id === 0x1f43b675) return false;
    if (element.id === 0x1654ae6b) {
      const track = readEbmlElement(bytes, element.data, element.end);
      return track?.id === 0xae && track.end === element.end && webMVoiceTrack(bytes, track);
    }
    offset = element.end;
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

module.exports = { hasWebMDocType, isFriendsVoiceFile, isFriendsVoiceMedia, maxVoiceBytes };
