'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

// These are the roots of the Signal runtime copied into friends-signal. Nested
// node_modules are traversed below, so they cannot escape the byte commitment.
const runtimePackages = Object.freeze([
  '@signalapp/libsignal-client', '@signalapp/libsignal-client-win32',
  '@signalapp/types', 'node-gyp-build', 'type-fest', 'zod', 'buffer',
  'semver', 'uuid', 'base64-js', 'ieee754',
]);
const executableFile = /\.(?:[cm]?js|json|node|wasm|bin)$/iu;

function friendsRuntimeClosureDigest(modulesRoot) {
  if (typeof modulesRoot !== 'string' || !path.isAbsolute(modulesRoot)) {
    throw new Error('Friends Signal runtime root is unavailable');
  }
  for (const directory of [path.dirname(modulesRoot), modulesRoot]) {
    const type = fs.lstatSync(directory);
    if (type.isSymbolicLink() || !type.isDirectory()) {
      throw new Error('Friends Signal runtime root is not a directory');
    }
  }
  const hash = createHash('sha256');
  let count = 0;
  function visit(relative) {
    const absolute = path.join(modulesRoot, relative);
    const type = fs.lstatSync(absolute);
    if (type.isSymbolicLink()) throw new Error('Friends Signal runtime contains a link');
    if (type.isDirectory()) {
      for (const child of fs.readdirSync(absolute).sort()) visit(path.join(relative, child));
      return;
    }
    if (!type.isFile()) throw new Error('Friends Signal runtime contains an unsupported entry');
    if (!executableFile.test(relative)) return;
    const name = relative.replaceAll('\\', '/');
    const bytes = fs.readFileSync(absolute);
    hash.update(name).update('\0').update(createHash('sha256').update(bytes).digest('hex')).update('\n');
    count += 1;
  }
  for (const name of runtimePackages) visit(name);
  if (count === 0) throw new Error('Friends Signal runtime is empty');
  return hash.digest('hex');
}

module.exports = { friendsRuntimeClosureDigest, runtimePackages };
