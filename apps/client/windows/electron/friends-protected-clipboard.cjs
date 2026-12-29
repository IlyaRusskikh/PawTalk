'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');
const maxTextBytes = 1024 * 1024;

// The OS clipboard is outside Paw's trust boundary. Keep only a digest and
// length of the last Friends copy in RAM. Electron 45 has async clipboard reads
// and no atomic compare-and-clear operation; checks cannot eliminate races.
function createFriendsProtectedClipboard(clipboard) {
  if (!clipboard || typeof clipboard.writeText !== 'function' ||
      typeof clipboard.readText !== 'function' || typeof clipboard.read !== 'function' ||
      typeof clipboard.clear !== 'function') throw new TypeError('Windows clipboard required');
  let copied = null;
  let copiedBytes = 0;
  let formats = null;
  let pending = Promise.resolve();

  function serialize(operation) {
    const result = pending.then(operation);
    pending = result.catch(() => {});
    return result;
  }

  function forget() {
    copied?.fill(0);
    copied = null;
    copiedBytes = 0;
    formats = null;
  }

  function digest(text) {
    return createHash('sha256').update(text, 'utf8').digest();
  }

  async function readFormats() {
    const items = await clipboard.read();
    if (!Array.isArray(items) || items.length !== 1 || !Array.isArray(items[0]?.types) ||
        items[0].types.some(value => typeof value !== 'string')) return null;
    return items[0].types.slice().sort();
  }

  function writeText(text) {
    if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > maxTextBytes)
      throw new TypeError('Invalid protected clipboard text');
    return serialize(async () => {
      forget();
      await clipboard.writeText(text);
      try {
        const [currentFormats, current] = await Promise.all([readFormats(), clipboard.readText()]);
        if (!currentFormats || current !== text) return;
        copied = digest(text);
        copiedBytes = Buffer.byteLength(text, 'utf8');
        formats = currentFormats;
      } catch { forget(); }
    });
  }

  function clearIfUnchanged() {
    return serialize(async () => {
      if (!copied) return false;
      try {
        const currentFormats = await readFormats();
        if (!currentFormats || currentFormats.length !== formats.length ||
            currentFormats.some((value, index) => value !== formats[index])) return false;
        const current = await clipboard.readText();
        if (typeof current !== 'string' || Buffer.byteLength(current, 'utf8') !== copiedBytes) return false;
        const observed = digest(current);
        try {
          if (!timingSafeEqual(observed, copied)) return false;
          await clipboard.clear();
          return true;
        } finally { observed.fill(0); }
      } catch { return false; }
      finally { forget(); }
    });
  }

  return Object.freeze({ writeText, readText: () => clipboard.readText(), clearIfUnchanged, forget });
}

module.exports = { createFriendsProtectedClipboard };
