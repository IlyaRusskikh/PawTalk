'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');
const maxTextBytes = 1024 * 1024;

// The OS clipboard is outside Paw's trust boundary. Keep only a digest and
// length of the last Friends copy in RAM. Electron has no atomic compare-and-clear operation;
// these synchronous checks minimize, but cannot eliminate, cross-process races.
function createFriendsProtectedClipboard(clipboard) {
  if (!clipboard || typeof clipboard.writeText !== 'function' ||
      typeof clipboard.readText !== 'function' || typeof clipboard.availableFormats !== 'function' ||
      typeof clipboard.clear !== 'function') throw new TypeError('Windows clipboard required');
  let copied = null;
  let copiedBytes = 0;
  let formats = null;

  function forget() {
    copied?.fill(0);
    copied = null;
    copiedBytes = 0;
    formats = null;
  }

  function digest(text) {
    return createHash('sha256').update(text, 'utf8').digest();
  }

  function readFormats() {
    const observed = clipboard.availableFormats();
    if (!Array.isArray(observed) || observed.some(value => typeof value !== 'string')) return null;
    return observed.slice().sort();
  }

  function writeText(text) {
    if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > maxTextBytes)
      throw new TypeError('Invalid protected clipboard text');
    forget();
    clipboard.writeText(text);
    try {
      const currentFormats = readFormats();
      if (!currentFormats) return;
      copied = digest(text);
      copiedBytes = Buffer.byteLength(text, 'utf8');
      formats = currentFormats;
    } catch { forget(); }
  }

  function clearIfUnchanged() {
    if (!copied) return false;
    try {
      const currentFormats = readFormats();
      if (!currentFormats || currentFormats.length !== formats.length ||
          currentFormats.some((value, index) => value !== formats[index])) return false;
      const current = clipboard.readText();
      if (typeof current !== 'string' || Buffer.byteLength(current, 'utf8') !== copiedBytes) return false;
      const observed = digest(current);
      try {
        if (!timingSafeEqual(observed, copied)) return false;
        clipboard.clear();
        return true;
      } finally { observed.fill(0); }
    } catch { return false; }
    finally { forget(); }
  }

  return Object.freeze({ writeText, readText: () => clipboard.readText(), clearIfUnchanged, forget });
}

module.exports = { createFriendsProtectedClipboard };
