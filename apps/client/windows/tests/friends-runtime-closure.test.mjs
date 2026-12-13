import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { friendsRuntimeClosureDigest, runtimePackages } =
  require('../electron/friends-runtime-closure.cjs');

test('Friends runtime commitment includes nested executable bytes and file names', t => {
  const root = mkdtempSync(path.join(tmpdir(), 'pawtalk-signal-closure-'));
  t.after(() => {
    assert.ok(path.basename(root).startsWith('pawtalk-signal-closure-'));
    rmSync(root, { recursive: true });
  });
  function put(relative, data) {
    const file = path.join(root, relative);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, data);
  }
  for (const name of runtimePackages) put(`${name}/package.json`, '{}');
  const original = friendsRuntimeClosureDigest(root);
  put('@signalapp/types/node_modules/zod/runtime.js', 'nested runtime');
  const nested = friendsRuntimeClosureDigest(root);
  assert.notEqual(nested, original);
  put('@signalapp/types/node_modules/zod/runtime.js', 'modified runtime');
  assert.notEqual(friendsRuntimeClosureDigest(root), nested);
  put('@signalapp/types/node_modules/zod/runtime.js', 'nested runtime');
  put('@signalapp/types/node_modules/zod/NOTICE', 'non-executable notice');
  assert.equal(friendsRuntimeClosureDigest(root), nested);
  put('@signalapp/types/node_modules/zod/extra.js', 'nested runtime');
  assert.notEqual(friendsRuntimeClosureDigest(root), nested);
  if (process.platform !== 'win32') {
    symlinkSync(path.join(root, '@signalapp/types/package.json'),
      path.join(root, '@signalapp/types/link.js'));
    assert.throws(() => friendsRuntimeClosureDigest(root), /contains a link/);
  }
});
