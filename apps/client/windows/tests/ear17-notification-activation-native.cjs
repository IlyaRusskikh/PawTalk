'use strict';

// Isolated Electron 45 Windows capability spike. No production Main import or send.
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { mkdtempSync, rmSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { app, Notification } = require('electron');

const mode = process.env.PAWTALK_EAR17_MODE;
const privateRoot = mkdtempSync(path.join(os.tmpdir(), 'pawtalk-ear17-'));
app.setPath('userData', privateRoot);
if (process.platform === 'win32') app.setAppUserModelId('local.pawtalk.ear17.qa');
app.on('window-all-closed', () => {});

function finish(code) {
  try { rmSync(privateRoot, { recursive: true, force: true }); } catch { /* Chromium may still hold its QA cache. */ }
  app.exit(code);
}

app.whenReady().then(async () => {
  try {
    assert.ok(['live', 'cold', 'unsupported', 'os-live'].includes(mode));
    assert.equal(process.versions.electron, '45.2.1');
    const canReply = Native => process.platform === 'win32' && Native?.isSupported?.() === true &&
      typeof Native.handleActivation === 'function';
    const supported = canReply(Notification);
    if (mode === 'unsupported') {
      assert.equal(canReply({ isSupported: () => false, handleActivation() {} }), false);
      assert.equal(canReply({ isSupported: () => true }), false);
      console.log('PASS unsupported capability does not construct a reply toast or accept input');
      finish(0);
      return;
    }
    if (!supported) {
      console.log('UNAVAILABLE Windows notification reply/activation capability');
      finish(0);
      return;
    }
    let active = true;
    let focused = true;
    let currentRevision = 1;
    const targets = new Map();
    const accepted = [];
    let onAccepted;
    function claim(token, reply) {
      if (typeof token !== 'string' || !/^[a-f0-9]{32}$/.test(token) ||
          typeof reply !== 'string' || reply.length === 0 || reply.length > 256 ||
          !active || !focused) return false;
      const target = targets.get(token);
      if (!target || target.revision !== currentRevision) return false;
      targets.delete(token); // Claim before any async work; duplicate sources cannot act twice.
      accepted.push({ target, reply });
      onAccepted?.();
      return true;
    }
    const activationHandler = details => {
      if (details?.type === 'reply') claim(details.arguments, details.reply);
    };
    Notification.handleActivation(activationHandler);
    assert.equal(typeof Notification.handleActivation, 'function');
    if (mode === 'cold') {
      // A new process has no in-memory target. A replayed Action Center token
      // must fail even if Windows invokes the registered global callback.
      const stale = 'a'.repeat(32);
      activationHandler({ type: 'reply', arguments: stale, reply: 'synthetic input' });
      assert.equal(accepted.length, 0);
      console.log('PASS cold process registered native callback; stale token rejected without a target');
      finish(0);
      return;
    }
    const token = randomBytes(16).toString('hex');
    const target = Object.freeze({ profile: 'synthetic-one', peer: 'synthetic-two', message: 'synthetic-three', revision: 1 });
    targets.set(token, target);
    const toast = new Notification({ title: 'PawTalk', body: 'New direct message', silent: true,
      hasReply: true, replyPlaceholder: 'Reply', id: token });
    assert.equal(toast.id, token);
    assert.equal(toast.title, 'PawTalk');
    assert.equal(toast.body, 'New direct message');
    assert.equal(toast.hasReply, true);
    assert.equal(toast.replyPlaceholder, 'Reply');
    toast.on('reply', (details, deprecatedReply) => claim(token, details?.reply ?? deprecatedReply));
    const shown = new Promise(resolve => {
      const timer = setTimeout(() => resolve(false), 3000);
      toast.once('show', () => { clearTimeout(timer); resolve(true); });
      toast.once('failed', () => { clearTimeout(timer); resolve(false); });
    });
    toast.show();
    const osShow = await shown;
    assert.equal(osShow, true, 'Windows did not show the QA reply toast');
    if (mode === 'os-live') {
      // Run only under an explicit interactive QA command. No synthetic reply
      // event is emitted here; the user must enter the harmless text "qa17".
      const observed = await Promise.race([
        new Promise(resolve => { onAccepted = () => resolve(true); }),
        new Promise(resolve => setTimeout(() => resolve(false), 45_000)),
      ]);
      assert.equal(observed, true, 'No real Windows reply callback arrived');
      assert.equal(accepted.length, 1);
      assert.equal(accepted[0].reply, 'qa17');
      assert.deepEqual(accepted[0].target, target);
      toast.close();
      console.log('PASS real Windows reply callback entered test-only Main; exact token claimed once; no send');
      finish(0);
      return;
    }
    // Model both callbacks for one OS action. This tests claim idempotency;
    // it does not pretend that Action Center delivered either callback.
    toast.emit('reply', { reply: 'synthetic input' });
    activationHandler({ type: 'reply', arguments: token, reply: 'synthetic input' });
    assert.equal(accepted.length, 1);
    assert.deepEqual(accepted[0].target, target);
    assert.equal(accepted[0].reply, 'synthetic input');
    const second = randomBytes(16).toString('hex');
    targets.set(second, { ...target, revision: 1 });
    active = false;
    assert.equal(claim(second, 'synthetic input'), false, 'lock must close reply');
    active = true;
    focused = false;
    assert.equal(claim(second, 'synthetic input'), false, 'foreground loss must close reply');
    focused = true;
    currentRevision = 2;
    assert.equal(claim(second, 'synthetic input'), false, 'relationship revision must close reply');
    assert.equal(claim('invalid', 'synthetic input'), false);
    toast.close();
    console.log('PASS native Windows reply toast show; in-memory exact token, duplicate, lock, focus and revision model');
    finish(0);
  } catch (error) {
    console.error(error.stack);
    finish(1);
  }
}).catch(error => { console.error(error.stack); finish(1); });
