'use strict';

const { inspectImage } = require('../../../../shared/image.mjs');
const { isFriendsVideoFile, isFriendsVideoMedia } = require('./friends-file-media.cjs');

const maxSourceBytes = 2 * 1024 * 1024;
const maxSourcePixels = 4 * 1024 * 1024;
const maxEdge = 288;
const maxPNGBytes = 384 * 1024;
const maxDecodeMs = 5_000;
const partition = 'pawtalk-friends-video-thumbnail';
const configuredSessions = new WeakSet();
const html = '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" ' +
  'content="default-src \'none\'; media-src blob:; base-uri \'none\'; form-action \'none\'">';
const documentURL = 'data:text/html;base64,' + Buffer.from(html).toString('base64');

function configureDecoder(contents) {
  const { session } = contents;
  if (!configuredSessions.has(session)) {
    session.setPermissionCheckHandler(() => false);
    session.setPermissionRequestHandler((_contents, _permission, respond) => respond(false));
    session.on('will-download', event => event.preventDefault());
    session.webRequest.onBeforeRequest(({ url }, respond) => {
      respond({ cancel: url !== documentURL && !url.startsWith('blob:null/') });
    });
    configuredSessions.add(session);
  }
  contents.setAudioMuted(true);
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-frame-navigate', event => event.preventDefault());
  contents.on('will-redirect', event => event.preventDefault());
  contents.on('will-attach-webview', event => event.preventDefault());
}

// Runs only in the isolated decoder. The calling window never hosts this code.
async function decodeVideoFrame(encoded, mediaType, { edge, maxPixels, maxBytes }) {
  const source = Uint8Array.fromBase64(encoded);
  const url = URL.createObjectURL(new Blob([source], { type: mediaType }));
  source.fill(0);
  const video = document.createElement('video');
  video.muted = true;
  video.preload = 'auto';
  const validSize = () => video.videoWidth > 0 && video.videoHeight > 0 && video.videoWidth * video.videoHeight <= maxPixels;
  try {
    await new Promise((resolve, reject) => {
      video.addEventListener('loadedmetadata', () => {
        if (!validSize()) reject(new Error('Unsupported video frame size'));
      }, { once: true });
      video.addEventListener('loadeddata', resolve, { once: true });
      video.addEventListener('error', reject, { once: true });
      video.src = url;
    });
    const { videoWidth: width, videoHeight: height } = video;
    if (!validSize()) return null;
    const canvas = document.createElement('canvas');
    const scale = Math.min(1, edge / Math.max(width, height));
    canvas.width = Math.max(1, Math.round(width * scale));
    canvas.height = Math.max(1, Math.round(height * scale));
    const context = canvas.getContext('2d');
    if (!context) return null;
    context.drawImage(video, 0, 0, canvas.width, canvas.height);
    const png = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
    context.clearRect(0, 0, canvas.width, canvas.height);
    if (png?.type !== 'image/png' || !png.size || png.size > maxBytes) return null;
    const bytes = new Uint8Array(await png.arrayBuffer());
    try {
      return bytes.toBase64();
    } finally {
      bytes.fill(0);
    }
  } finally {
    video.removeAttribute('src');
    video.load();
    URL.revokeObjectURL(url);
  }
}

function readPNG(encoded) {
  if (typeof encoded !== 'string' || encoded.length > Math.ceil(maxPNGBytes / 3) * 4) return null;
  const bytes = Buffer.from(encoded, 'base64');
  try {
    if (!bytes.length || bytes.length > maxPNGBytes || bytes.toString('base64') !== encoded) return null;
    const image = inspectImage(bytes);
    if (image?.mime !== 'image/png' || Math.max(image.width, image.height) > maxEdge) return null;
    return { mediaType: 'image/png', bytes: Uint8Array.from(bytes).buffer };
  } finally {
    bytes.fill(0);
  }
}

async function createFriendsVideoThumbnail({ BrowserWindow, bytes, mediaType, requireCurrent, signal }) {
  const isCurrent = () => !signal?.aborted && requireCurrent() === true;
  let window;
  let timeout;
  let cancel;
  try {
    if (typeof BrowserWindow !== 'function' || typeof requireCurrent !== 'function' || !isCurrent() ||
        (!(bytes instanceof Uint8Array) && !(bytes instanceof ArrayBuffer)) ||
        !bytes.byteLength || bytes.byteLength > maxSourceBytes || !isFriendsVideoMedia(mediaType)) return null;
    const input = bytes instanceof ArrayBuffer ? Buffer.from(bytes) : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (!isFriendsVideoFile(input, mediaType)) return null;
    const interrupted = new Promise(resolve => {
      cancel = () => resolve(null);
      signal?.addEventListener('abort', cancel, { once: true });
      timeout = setTimeout(cancel, maxDecodeMs);
    });
    window = new BrowserWindow({
      show: false, focusable: false, skipTaskbar: true,
      webPreferences: { partition, sandbox: true, contextIsolation: true, nodeIntegration: false,
        webSecurity: true, webviewTag: false, devTools: false, v8CacheOptions: 'none', backgroundThrottling: false },
    });
    const { webContents } = window;
    configureDecoder(webContents);
    const decode = async () => {
      if (!isCurrent()) return null;
      await window.loadURL(documentURL);
      if (!isCurrent() || webContents.getURL() !== documentURL) return null;
      const limits = { edge: maxEdge, maxPixels: maxSourcePixels, maxBytes: maxPNGBytes };
      return webContents.executeJavaScript(`(${decodeVideoFrame})(${JSON.stringify(input.toString('base64'))}, ` +
        `${JSON.stringify(mediaType)}, ${JSON.stringify(limits)})`);
    };
    const encoded = await Promise.race([decode(), interrupted]);
    return isCurrent() ? readPNG(encoded) : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
    if (cancel) signal?.removeEventListener('abort', cancel);
    if (window && !window.isDestroyed()) window.destroy();
  }
}

module.exports = { createFriendsVideoThumbnail };
