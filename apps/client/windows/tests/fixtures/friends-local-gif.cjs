'use strict';

function animatedGIF({ frames = 2, width = 1, height = 1 } = {}) {
  const header = Buffer.from('47494638396101000100800000000000ffffff', 'hex');
  header.writeUInt16LE(width, 6);
  header.writeUInt16LE(height, 8);
  const loop = Buffer.from('21ff0b4e45545343415045322e300301000000', 'hex');
  const raster = (index) => Buffer.from([
    0x21, 0xf9, 4, 4, 20, 0, 0, 0,
    0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0,
    2, 2, index % 2 ? 0x4c : 0x44, 0x01, 0,
  ]);
  return Buffer.concat([header, loop, ...Array.from({ length: frames }, (_, index) => raster(index)), Buffer.of(0x3b)]);
}

function dictionaryGIF() {
  const width = 100;
  const height = 50;
  const pixels = width * height;
  const header = Buffer.from('47494638396101000100800000000000ffffff', 'hex');
  header.writeUInt16LE(width, 6);
  header.writeUInt16LE(height, 8);
  const descriptor = Buffer.from('2c00000000010001000002', 'hex');
  descriptor.writeUInt16LE(width, 5);
  descriptor.writeUInt16LE(height, 7);
  const data = [];
  let word = 0;
  let bits = 0;
  let codeWidth = 3;
  let next = 6;
  function write(code) {
    word |= code << bits;
    bits += codeWidth;
    while (bits >= 8) {
      data.push(word & 255);
      word >>>= 8;
      bits -= 8;
    }
  }
  write(4);
  write(0);
  write(6); // Invalid as a fixed dictionary entry, valid as the next inferred code.
  next++;
  for (let pixel = 3; pixel < pixels; pixel++) {
    write(pixel % 2);
    if (next < 4096 && ++next === 1 << codeWidth && codeWidth < 12) codeWidth++;
  }
  write(5);
  if (bits) data.push(word);
  const blocks = [];
  for (let offset = 0; offset < data.length; offset += 255) {
    const block = data.slice(offset, offset + 255);
    blocks.push(Buffer.from([block.length, ...block]));
  }
  return Buffer.concat([header, descriptor, ...blocks, Buffer.of(0, 0x3b)]);
}

module.exports = { animatedGIF, dictionaryGIF };
