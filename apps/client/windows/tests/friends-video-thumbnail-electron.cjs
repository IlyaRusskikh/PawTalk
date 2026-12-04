'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { app, BrowserWindow, nativeImage, session } = require('electron');
const { inspectImage } = require('../../../../shared/image.mjs');
const { createFriendsVideoThumbnail } = require('../electron/friends-video-thumbnail.cjs');
const { encodeFriendsOutgoingFilePreview } = require('../electron/friends-file-preview-media.cjs');
const { sealFriendsFile } = require('../electron/friends-file-crypto.cjs');
const { friendsFileAAD, buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');

app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-friends-video-thumbnail-')));
app.disableHardwareAcceleration();

async function recordFixture(type, width = 320, height = 180) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext('2d');
  const stream = canvas.captureStream(20);
  const recorder = new MediaRecorder(stream, { mimeType: type });
  const chunks = [];
  recorder.addEventListener('dataavailable', event => chunks.push(event.data));
  const done = new Promise((resolve, reject) => {
    recorder.addEventListener('stop', () => resolve(new Blob(chunks)), { once: true });
    recorder.addEventListener('error', event => reject(event.error), { once: true });
  });
  let step = 0;
  const draw = () => {
    context.fillStyle = '#db9650';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = '#2259b3';
    context.fillRect(step++ * 4, 20, 72, 96);
  };
  draw();
  recorder.start();
  const ticker = setInterval(draw, 50);
  try {
    await new Promise(resolve => setTimeout(resolve, 600));
    recorder.stop();
    return new Uint8Array(await (await done).arrayBuffer()).toBase64();
  } finally {
    clearInterval(ticker);
    stream.getTracks().forEach(track => track.stop());
  }
}

async function sealedFixture(directory, bytes, type, ordinal) {
  const file = { fileId: String(ordinal).repeat(64), messageId: '4'.repeat(64), originProfileId: '5'.repeat(64),
    originDeviceId: '6'.repeat(64), originAuthorization: '7'.repeat(64), peerProfileId: '8'.repeat(64),
    plaintextBytes: bytes.length, kind: 'video', mediaType: type, originalName: 'fixture.' + type.split('/')[1] };
  const pathName = path.join(directory, file.fileId + '.sealed');
  const handle = await fs.promises.open(pathName, 'wx+');
  const source = { stat: async () => ({ isFile: () => true, size: bytes.length }),
    async read(target, offset, length, position) { return { bytesRead: bytes.copy(target, offset, position, position + length) }; } };
  try {
    const sealed = await sealFriendsFile(source, handle, { plaintextBytes: bytes.length, aad: friendsFileAAD(file) });
    try { return { pathName, manifest: buildFriendsFileManifest(file, sealed) }; }
    finally { sealed.key.fill(0); }
  } finally { await handle.close(); }
}

app.whenReady().then(async () => {
  const source = new BrowserWindow({ show: false, webPreferences: {
    sandbox: true, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false,
  } });
  const decoders = [];
  class TrackingWindow extends BrowserWindow {
    constructor(options) {
      super(options);
      decoders.push(this);
      assert.equal(options.show, false);
      assert.equal(options.webPreferences.sandbox, true);
      assert.equal(options.webPreferences.contextIsolation, true);
      assert.equal(options.webPreferences.nodeIntegration, false);
      assert.equal(options.webPreferences.preload, undefined);
      assert.notEqual(this.webContents.session, session.defaultSession);
      assert.equal(this.webContents.session.isPersistent(), false);
      assert.equal(this.webContents.session.getStoragePath(), null);
    }

    async loadURL(...arguments_) {
      await super.loadURL(...arguments_);
      assert.equal(await this.webContents.executeJavaScript(`Promise.all([
        window.open('about:blank') === null,
        fetch('data:text/plain,private').then(() => false, () => true),
        typeof window.require === 'undefined'
      ]).then(results => results.every(Boolean))`), true);
    }
  }
  const thumbnail = (bytes, mediaType, options = {}) => createFriendsVideoThumbnail({
    BrowserWindow: TrackingWindow, bytes, mediaType, requireCurrent: () => true, ...options,
  });
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'pawtalk-sealed-preview-'));
  try {
    await source.loadURL('data:text/html,<title>Friends video fixture</title>');
    let mp4;
    for (const [type, codec] of [['video/mp4', 'avc1.42001f'], ['video/webm', 'vp8']]) {
      const bytes = Buffer.from(await source.webContents.executeJavaScript(`(${recordFixture})(${JSON.stringify(type + ';codecs=' + codec)})`), 'base64');
      if (type === 'video/mp4') mp4 = bytes;
      const preview = await thumbnail(bytes, type);
      assert.ok(preview, `missing preview for ${type}`);
      assert.equal(preview.mediaType, 'image/png');
      const png = Buffer.from(preview.bytes);
      assert.ok(png.length <= 384 * 1024);
      assert.deepEqual(inspectImage(png), { mime: 'image/png', width: 288, height: 162 });
      const bitmap = nativeImage.createFromBuffer(png).toBitmap();
      const colors = new Set();
      for (let offset = 0; offset < bitmap.length; offset += 64) colors.add(bitmap.readUInt32LE(offset));
      assert.ok(colors.size >= 2, `empty frame for ${type}`);
      assert.equal(decoders.at(-1).isDestroyed(), true);
    }

    const headerBytes = mp4.readUInt32BE(0);
    assert.ok(headerBytes < mp4.length);
    assert.equal(await thumbnail(mp4.subarray(0, headerBytes), 'video/mp4'), null);
    assert.equal(decoders.length, 3, 'a valid container prefix with no frame reaches the sandbox');
    assert.equal(decoders.at(-1).isDestroyed(), true);
    assert.equal(await thumbnail(mp4, 'video/webm'), null);
    assert.equal(await thumbnail(mp4, 'image/png'), null);
    assert.equal(await thumbnail(Buffer.alloc(2 * 1024 * 1024 + 1), 'video/mp4'), null);
    assert.equal(decoders.length, 3);

    const largeFrame = Buffer.from(await source.webContents.executeJavaScript(
      `(${recordFixture})('video/webm;codecs=vp8', 2060, 2060)`), 'base64');
    assert.ok(largeFrame.length > 0 && largeFrame.length < 2 * 1024 * 1024);
    assert.equal(await thumbnail(largeFrame, 'video/webm'), null);
    assert.equal(decoders.length, 4, 'a small encoded file can exceed the decoded pixel budget');
    assert.equal(decoders.at(-1).isDestroyed(), true);

    const abort = new AbortController();
    const pending = thumbnail(mp4, 'video/mp4', { signal: abort.signal });
    abort.abort();
    assert.equal(await pending, null);
    assert.equal(decoders.length, 5);
    assert.equal(decoders.at(-1).isDestroyed(), true);
    assert.equal(await thumbnail(mp4, 'video/mp4', { signal: abort.signal }), null);
    assert.equal(await thumbnail(mp4, 'video/mp4', { requireCurrent: () => false }), null);
    assert.equal(decoders.length, 5);
    assert.deepEqual(BrowserWindow.getAllWindows(), [source]);
    let file;
    for (const [index, [type, codec]] of [['video/mp4', 'avc1.42001f'], ['video/webm', 'vp8']].entries()) {
      const bytes = Buffer.from(await source.webContents.executeJavaScript(`(${recordFixture})(${JSON.stringify(type + ';codecs=' + codec)})`), 'base64');
      try {
        file = await sealedFixture(directory, bytes, type, index + 1);
        assert.equal(fs.readFileSync(file.pathName).includes(bytes), false);
        const jpg = await encodeFriendsOutgoingFilePreview({ nativeImage, BrowserWindow: TrackingWindow, directory,
          manifest: file.manifest, requireCurrent: () => true });
        assert.ok(jpg?.length && jpg.length <= 12 * 1024);
        try { assert.deepEqual(inspectImage(jpg), { mime: 'image/jpeg', width: 288, height: 162 }); }
        finally { jpg.fill(0); }
        assert.equal(decoders.at(-1).isDestroyed(), true);
      } finally { bytes.fill(0); }
    }
    const initialFiles = fs.readdirSync(directory).sort();
    assert.deepEqual(initialFiles, ['1'.repeat(64) + '.sealed', '2'.repeat(64) + '.sealed']);
    const aborted = new AbortController();
    class CancelledDecoder extends TrackingWindow {
      constructor(options) {
        super(options);
        aborted.abort();
      }
    }
    await assert.rejects(encodeFriendsOutgoingFilePreview({ nativeImage, BrowserWindow: CancelledDecoder, directory,
      manifest: file.manifest, signal: aborted.signal, requireCurrent: () => true }), { name: 'AbortError' });
    assert.equal(decoders.at(-1).isDestroyed(), true);
    assert.deepEqual(BrowserWindow.getAllWindows(), [source]);
    assert.deepEqual(fs.readdirSync(directory).sort(), initialFiles);
    console.log('Friends video thumbnails: real MP4/WebM and sealed JPEG inputs, isolated decoder, bounds and cancellation passed');
  } finally {
    source.destroy();
    for (const ordinal of ['1', '2']) fs.rmSync(path.join(directory, ordinal.repeat(64) + '.sealed'), { force: true });
    fs.rmdirSync(directory);
  }
  app.quit();
}).catch(error => {
  console.error(error);
  app.exit(1);
});
