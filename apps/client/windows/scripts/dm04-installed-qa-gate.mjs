import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, readFile, realpath, writeFile } from 'node:fs/promises';

const fields = [
  ['main', 'const enableLiveTyping = false;', 'const enableLiveTyping = true;'],
  ['preload', 'const friendsTypingAvailable = false;', 'const friendsTypingAvailable = true;'],
];
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

// Only an unpublished QA project created from an exact Git archive may call
// this helper. The checked-out production sources are read and never written.
export async function enableDM04InstalledQAGate({ source, archived }) {
  const hashes = {};
  const changes = [];
  for (const [part, disabled, enabled] of fields) {
    const archivedFile = await lstat(archived[part]);
    assert.equal(archivedFile.isFile() && !archivedFile.isSymbolicLink(), true,
      `DM-04 QA ${part} must be a regular archived file`);
    assert.notEqual(await realpath(archived[part]), await realpath(source[part]),
      `DM-04 QA ${part} aliases production source`);
    const original = await readFile(source[part]);
    const copy = await readFile(archived[part]);
    assert.deepEqual(copy, original, `DM-04 QA ${part} is not the archived production source`);
    const text = copy.toString('utf8');
    assert.equal(text.split(disabled).length, 2, `DM-04 QA ${part} gate changed or duplicated`);
    assert.equal(text.includes(enabled), false, `DM-04 QA ${part} was already enabled`);
    hashes[part] = digest(original);
    changes.push([archived[part], Buffer.from(text.replace(disabled, enabled))]);
  }
  for (const [file, bytes] of changes) await writeFile(file, bytes);
  for (const [part, disabled] of fields) {
    const current = await readFile(source[part]);
    assert.equal(digest(current), hashes[part], `Production DM-04 ${part} changed`);
    assert.equal(current.toString('utf8').includes(disabled), true);
  }
  return Object.freeze({ qaOnly: true, productionSourceSha256: hashes });
}
