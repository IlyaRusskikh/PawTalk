export const maxFriendsClipboardBytes = 16 * 1024 * 1024;
export const maxFriendsClipboardFiles = 10;

const utf8 = new TextEncoder();

export function validFriendsClipboardName(name) {
  return typeof name === 'string' && name.length <= 255 && name.isWellFormed() &&
    name.trim().length > 0 && name !== '.' && name !== '..' &&
    !/[<>:"/\\|?*\x00-\x1f\x7f\p{Bidi_Control}]/u.test(name) && utf8.encode(name).byteLength <= 255;
}

export function readFriendsClipboardFiles(files) {
  if (!Array.isArray(files) || files.length < 1 || files.length > maxFriendsClipboardFiles ||
      Reflect.ownKeys(files).length !== files.length + 1) return null;
  let total = 0;
  for (const file of files) {
    if (!file || typeof file !== 'object' || Reflect.ownKeys(file).length !== 2 ||
        !Object.hasOwn(file, 'name') || !Object.hasOwn(file, 'bytes') || !validFriendsClipboardName(file.name)) return null;
    const { bytes } = file;
    if (!(bytes instanceof Uint8Array) || !(bytes.buffer instanceof ArrayBuffer) || bytes.byteOffset !== 0 ||
        bytes.byteLength !== bytes.buffer.byteLength || bytes.byteLength === 0) return null;
    total += bytes.byteLength;
    if (total > maxFriendsClipboardBytes) return null;
  }
  return files;
}
