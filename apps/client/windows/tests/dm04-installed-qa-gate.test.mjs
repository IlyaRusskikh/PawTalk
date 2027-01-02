import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { enableDM04InstalledQAGate } from '../scripts/dm04-installed-qa-gate.mjs';

const main = 'const enableLiveTyping = false;\n';
const preload = 'const friendsTypingAvailable = false;\n';

async function fixture(work) {
  const source = { main: path.join(work, 'source-main.cjs'),
    preload: path.join(work, 'source-preload.cjs') };
  const archived = { main: path.join(work, 'qa-main.cjs'),
    preload: path.join(work, 'qa-preload.cjs') };
  for (const files of [source, archived]) {
    await writeFile(files.main, main);
    await writeFile(files.preload, preload);
  }
  return { source, archived };
}

test('DM-04 installed QA gate changes only exact archived sources', async () => {
  const work = await mkdtemp(path.join(tmpdir(), 'pawtalk-dm04-qa-'));
  try {
    const files = await fixture(work);
    const result = await enableDM04InstalledQAGate(files);
    assert.equal(result.qaOnly, true);
    assert.equal((await readFile(files.source.main, 'utf8')), main);
    assert.equal((await readFile(files.source.preload, 'utf8')), preload);
    assert.equal((await readFile(files.archived.main, 'utf8')), main.replace('false', 'true'));
    assert.equal((await readFile(files.archived.preload, 'utf8')), preload.replace('false', 'true'));
  } finally { await rm(work, { recursive: true, force: true }); }
});

test('DM-04 installed QA gate refuses source drift before changing either file', async () => {
  const work = await mkdtemp(path.join(tmpdir(), 'pawtalk-dm04-qa-'));
  try {
    const files = await fixture(work);
    await writeFile(files.archived.preload, preload.replace('false', 'true'));
    await assert.rejects(enableDM04InstalledQAGate(files), /not the archived production source/);
    assert.equal(await readFile(files.archived.main, 'utf8'), main);
    await writeFile(files.archived.preload, preload);
    await writeFile(files.source.preload, preload.replace(' = false', ' = 0'));
    await writeFile(files.archived.preload, preload.replace(' = false', ' = 0'));
    await assert.rejects(enableDM04InstalledQAGate(files), /gate changed or duplicated/);
    assert.equal(await readFile(files.archived.main, 'utf8'), main);
  } finally { await rm(work, { recursive: true, force: true }); }
});

test('DM-04 installed QA gate refuses paths that alias production', async () => {
  const work = await mkdtemp(path.join(tmpdir(), 'pawtalk-dm04-qa-'));
  try {
    const files = await fixture(work);
    files.archived.main = files.source.main;
    await assert.rejects(enableDM04InstalledQAGate(files), /aliases production source/);
    assert.equal(await readFile(files.source.main, 'utf8'), main);
  } finally { await rm(work, { recursive: true, force: true }); }
});

test('DM-04 QA patch matches the current production gates without writing them', async () => {
  const work = await mkdtemp(path.join(tmpdir(), 'pawtalk-dm04-qa-'));
  const source = { main: path.resolve(import.meta.dirname, '../electron/main.cjs'),
    preload: path.resolve(import.meta.dirname, '../electron/preload.cjs') };
  const archived = { main: path.join(work, 'qa-main.cjs'),
    preload: path.join(work, 'qa-preload.cjs') };
  try {
    for (const part of ['main', 'preload']) {
      await writeFile(archived[part], await readFile(source[part]));
    }
    const result = await enableDM04InstalledQAGate({ source, archived });
    assert.equal(result.qaOnly, true);
    assert.equal((await readFile(source.main, 'utf8')).includes('const enableLiveTyping = false;'), true);
    assert.equal((await readFile(source.preload, 'utf8')).includes('const friendsTypingAvailable = false;'), true);
  } finally { await rm(work, { recursive: true, force: true }); }
});
