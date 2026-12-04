export const maxLocalFriendsGIFBytes = 2 * 1024 * 1024;
const maxEdge = 2048;
const maxFrames = 120;
const maxFrameCanvasPixels = 16 * 1024 * 1024;

export function isFriendsGIFFile(kind, mediaType, name) {
  return kind === 'file' && mediaType === 'application/octet-stream' && typeof name === 'string' &&
    /\.gif$/i.test(name);
}

function colorCount(flags) {
  return (flags & 0x80) === 0 ? 0 : 1 << ((flags & 7) + 1);
}

function afterSubBlocks(bytes, start) {
  let position = start;
  while (position < bytes.length) {
    const length = bytes[position++];
    if (length === 0) return position;
    position += length;
  }
  return -1;
}

// Validate the LZW stream using lengths only. The renderer owns raster decode.
function afterRaster(bytes, start, minimum, colors, pixels, lengths) {
  if (minimum < 2 || minimum > 8) return -1;
  const clear = 1 << minimum;
  const end = clear + 1;
  let next = end + 1;
  let codeWidth = minimum + 1;
  let previousLength = 0;
  let count = 0;
  let position = start;
  let blockEnd = start;
  let bits = 0;
  let available = 0;
  while (position < bytes.length) {
    while (available < codeWidth) {
      if (position === blockEnd) {
        const size = bytes[position++];
        if (!size || position + size > bytes.length) return -1;
        blockEnd = position + size;
      }
      bits |= bytes[position++] << available;
      available += 8;
    }
    const code = bits & ((1 << codeWidth) - 1);
    bits >>>= codeWidth;
    available -= codeWidth;
    if (code === end) return count === pixels ? afterSubBlocks(bytes, blockEnd) : -1;
    if (code === clear) {
      next = end + 1;
      codeWidth = minimum + 1;
      previousLength = 0;
      continue;
    }
    let length;
    if (code < clear && code < colors) length = 1;
    else if (previousLength && code > end && code < next) length = lengths[code];
    else if (previousLength && code === next && next < lengths.length) length = previousLength + 1;
    else return -1;
    count += length;
    if (count > pixels) return -1;
    if (previousLength && next < lengths.length) {
      lengths[next++] = previousLength + 1;
      if (next === 1 << codeWidth && codeWidth < 12) codeWidth++;
    }
    previousLength = length;
  }
  return -1;
}

export function inspectLocalFriendsGIF(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 14 || bytes.length > maxLocalFriendsGIFBytes ||
      bytes[0] !== 0x47 || bytes[1] !== 0x49 || bytes[2] !== 0x46 || bytes[3] !== 0x38 ||
      (bytes[4] !== 0x37 && bytes[4] !== 0x39) || bytes[5] !== 0x61) return null;
  const data = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const width = data.getUint16(6, true);
  const height = data.getUint16(8, true);
  if (!width || !height || width > maxEdge || height > maxEdge) return null;
  const globalColors = colorCount(bytes[10]);
  const lengths = new Uint16Array(4096);
  let position = 13 + 3 * globalColors;
  let frames = 0;
  let control;
  while (position < bytes.length) {
    const block = bytes[position++];
    if (block === 0x3b) return frames && !control && position === bytes.length ? { width, height, frames } : null;
    if (block === 0x21) {
      const extension = bytes[position++];
      if (extension === 0xf9) {
        if (control || bytes[position] !== 4 || bytes[position + 5] !== 0 || (bytes[position + 1] & 0xf0) !== 0) return null;
        control = { transparency: (bytes[position + 1] & 1) !== 0, index: bytes[position + 4] };
        position += 6;
      } else if (extension === 0xfe || extension === 0xff && bytes[position] === 11) {
        position = afterSubBlocks(bytes, position);
      } else {
        return null;
      }
      if (position < 0) return null;
      continue;
    }
    if (block !== 0x2c || position + 10 > bytes.length || ++frames > maxFrames ||
        width * height * frames > maxFrameCanvasPixels) return null;
    const left = data.getUint16(position, true);
    const top = data.getUint16(position + 2, true);
    const frameWidth = data.getUint16(position + 4, true);
    const frameHeight = data.getUint16(position + 6, true);
    if (!frameWidth || !frameHeight || left + frameWidth > width || top + frameHeight > height) return null;
    const localColors = colorCount(bytes[position + 8]);
    const colors = localColors || globalColors;
    if (!colors || control?.transparency && control.index >= colors) return null;
    control = undefined;
    position += 9 + 3 * localColors;
    if (position >= bytes.length) return null;
    position = afterRaster(bytes, position + 1, bytes[position], colors, frameWidth * frameHeight, lengths);
    if (position < 0) return null;
  }
  return null;
}
