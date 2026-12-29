'use strict';

// The native addon accepts an HWND only. Keep the BrowserWindow and its handle
// inside Main; neither renderer IPC nor a caller-supplied ID can choose a window.
function createPawLockNativeAdapter({ native, getWindow, windowId }) {
  if (typeof getWindow !== 'function' || typeof windowId !== 'string' || !windowId) {
    throw new TypeError('A bound Paw window is required');
  }
  const boundWindow = getWindow();
  if (!boundWindow || typeof boundWindow.getNativeWindowHandle !== 'function') {
    throw new TypeError('A native Paw window is required');
  }
  const validNative = native && typeof native.availability === 'function' && typeof native.verify === 'function';
  const unavailableReasons = new Set(['unavailable', 'device-missing', 'not-configured', 'policy-denied', 'busy', 'error']);
  return Object.freeze({
    async availability() {
      if (!validNative) return 'unavailable';
      try {
        const result = await native.availability();
        return result === 'available' || unavailableReasons.has(result) ? result : 'error';
      } catch { return 'error'; }
    },
    async verify(input) {
      try {
        if (!validNative || input?.windowId !== windowId || input?.message !== 'Confirm access to Paw' ||
            Reflect.ownKeys(input).length !== 2) return 'unavailable';
      } catch { return 'unavailable'; }
      let window;
      try { window = getWindow(); } catch { return 'unavailable'; }
      if (window !== boundWindow || window.isDestroyed() || !window.isVisible() || window.isMinimized() || !window.isFocused()) {
        return 'unavailable';
      }
      let handle;
      try { handle = window.getNativeWindowHandle(); } catch { return 'unavailable'; }
      if (!Buffer.isBuffer(handle) || handle.length !== (process.arch === 'x64' ? 8 : 4)) return 'unavailable';
      const boundHandle = Buffer.from(handle);
      try {
        const result = await native.verify(boundHandle);
        // A BrowserWindow object can outlive its underlying HWND. Never accept
        // a result for a replaced or hidden native window.
        if (getWindow() !== boundWindow || boundWindow.isDestroyed() || !boundWindow.isVisible() ||
            boundWindow.isMinimized()) return 'unavailable';
        const currentHandle = boundWindow.getNativeWindowHandle();
        if (!Buffer.isBuffer(currentHandle) ||
            !currentHandle.equals(boundHandle)) return 'unavailable';
        return result === 'verified' || result === 'cancelled' || result === 'retries-exhausted' ||
          unavailableReasons.has(result) ? result : 'error';
      } catch { return 'error'; }
    },
  });
}

module.exports = { createPawLockNativeAdapter };
