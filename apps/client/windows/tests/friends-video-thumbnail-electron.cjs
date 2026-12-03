'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { app, BrowserWindow, nativeImage, session } = require('electron');
const { inspectImage } = require('../../../../shared/image.mjs');
const { createFriendsVideoThumbnail } = require('../electron/friends-video-thumbnail.cjs');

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
    console.log('Friends video thumbnails: MP4/WebM, corrupt and oversized input, isolated window and cancellation passed');
  } finally {
    source.destroy();
  }
  app.quit();
}).catch(error => {
  console.error(error);
  app.exit(1);
});
