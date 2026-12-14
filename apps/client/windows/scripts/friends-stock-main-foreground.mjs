// CDP can focus a page without activating its native Electron window. Friends
// Main deliberately requires the latter for protected operations.
export async function requireInstalledMainForeground({ bringToFront, focusDocument, documentFocused,
  windowActive, activateWindow, pause = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  await bringToFront();
  await focusDocument();
  let activated = false;
  let activationError;
  let stableFocus = 0;
  for (let attempt = 0; attempt < 60; attempt++) {
    const active = await windowActive();
    const focused = await documentFocused();
    stableFocus = active === true && focused === true ? stableFocus + 1 : 0;
    if (stableFocus >= 3) return;
    if (!activated && attempt >= 5 && active !== true) {
      activated = true;
      try { await activateWindow(); } catch (error) { activationError = error; }
    }
    await pause(100);
  }
  throw new Error('Installed Client did not gain native window and document focus' +
    (activationError ? ` (activation failed: ${activationError.message})` : ''));
}
