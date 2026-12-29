import assert from 'node:assert/strict';
import test from 'node:test';
import adapter from '../electron/paw-lock-native-adapter.cjs';

const { createPawLockNativeAdapter } = adapter;
const handle = Buffer.alloc(process.arch === 'x64' ? 8 : 4, 7);

function fixture() {
  let focused = true;
  let visible = true;
  let destroyed = false;
  let calls = 0;
  let window = { isDestroyed: () => destroyed, isVisible: () => visible,
    isMinimized: () => false, isFocused: () => focused,
    getNativeWindowHandle: () => handle };
  const native = { availability: async () => 'available', async verify(received) {
    calls++;
    assert.deepEqual(received, handle);
    assert.notEqual(received, handle, 'native receives its own handle snapshot');
    return 'verified';
  } };
  const bridge = createPawLockNativeAdapter({ native, getWindow: () => window, windowId: 'bound-window' });
  return { bridge, calls: () => calls, setFocus: value => { focused = value; },
    setVisible: value => { visible = value; }, setDestroyed: value => { destroyed = value; },
    replaceWindow: () => { window = { ...window }; } };
}

test('only Main-bound foreground window can request the native dialog', async () => {
  const f = fixture();
  assert.equal(await f.bridge.availability(), 'available');
  assert.equal(await f.bridge.verify({ windowId: 'foreign-window', message: 'Confirm access to Paw' }), 'unavailable');
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'personal message' }), 'unavailable');
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw', hwnd: handle }), 'unavailable');
  f.setFocus(false);
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw' }), 'unavailable');
  f.setFocus(true);
  f.setVisible(false);
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw' }), 'unavailable');
  f.setVisible(true);
  f.setDestroyed(true);
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw' }), 'unavailable');
  f.setDestroyed(false);
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw' }), 'verified');
  f.replaceWindow();
  assert.equal(await f.bridge.verify({ windowId: 'bound-window', message: 'Confirm access to Paw' }), 'unavailable');
  assert.equal(f.calls(), 1);
});

test('missing addon, malformed handle and unexpected statuses fail closed', async () => {
  const unavailable = createPawLockNativeAdapter({ native: null,
    getWindow: () => ({ getNativeWindowHandle: () => handle }), windowId: 'window' });
  assert.equal(await unavailable.availability(), 'unavailable');
  assert.equal(await unavailable.verify({ windowId: 'window', message: 'Confirm access to Paw' }), 'unavailable');
  let result = 'unexpected';
  const native = { availability: async () => result, verify: async () => result };
  let handleValue = Buffer.alloc(0);
  const window = { isDestroyed: () => false, isVisible: () => true, isMinimized: () => false,
    isFocused: () => true, getNativeWindowHandle: () => handleValue };
  const bridge = createPawLockNativeAdapter({ native, getWindow: () => window, windowId: 'window' });
  assert.equal(await bridge.availability(), 'error');
  assert.equal(await bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' }), 'unavailable');
  handleValue = handle;
  assert.equal(await bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' }), 'error');
  result = 'unavailable';
  assert.equal(await bridge.availability(), 'unavailable', 'unsupported Windows remains distinct from API failure');
  assert.equal(await bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' }), 'unavailable');
  result = 'cancelled';
  assert.equal(await bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' }), 'cancelled');
  for (const reason of ['device-missing', 'not-configured', 'policy-denied', 'busy', 'retries-exhausted']) {
    result = reason;
    assert.equal(await bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' }), reason);
    assert.equal(await bridge.availability(), reason === 'retries-exhausted' ? 'error' : reason);
  }
});

test('a late native success cannot authorize a replaced window', async () => {
  let finish;
  let window = { isDestroyed: () => false, isVisible: () => true, isMinimized: () => false,
    isFocused: () => true, getNativeWindowHandle: () => handle };
  const bridge = createPawLockNativeAdapter({ native: { availability: async () => 'available',
    verify: () => new Promise(resolve => { finish = resolve; }) },
  getWindow: () => window, windowId: 'window' });
  const result = bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' });
  window = { ...window };
  finish('verified');
  assert.equal(await result, 'unavailable');
});

test('a late result cannot authorize a replaced HWND or hidden window', async () => {
  for (const change of ['handle', 'hidden']) {
    let finish;
    const window = { isDestroyed: () => false, isVisible: () => change !== 'hidden' || !finish,
      isMinimized: () => false, isFocused: () => true,
      getNativeWindowHandle: () => change === 'handle' && finish ? Buffer.alloc(handle.length, 9) : handle };
    const bridge = createPawLockNativeAdapter({ native: { availability: async () => 'available',
      verify: () => new Promise(resolve => { finish = resolve; }) },
    getWindow: () => window, windowId: 'window' });
    const result = bridge.verify({ windowId: 'window', message: 'Confirm access to Paw' });
    finish('verified');
    assert.equal(await result, 'unavailable', change);
  }
});
