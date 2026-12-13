import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { capture } from '../scripts/capture-friends-signal-link-output.mjs';

test('link evidence capture keeps successful command bytes', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-link-capture-'));
  try {
    const output = path.join(dir, 'success.txt');
    assert.equal(await capture(1024, output, process.execPath,
      ['-e', 'process.stdout.write("source"); process.stderr.write("link")']), 10);
    assert.equal((await readFile(output)).length, 10);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('link evidence capture stops a running command at the byte limit', { timeout: 5000 }, async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-link-capture-'));
  try {
    const output = path.join(dir, 'overflow.txt');
    await assert.rejects(capture(1024, output, process.execPath,
      ['-e', 'process.stdout.write("x".repeat(8192)); setInterval(() => {}, 1000)']), /exceeded 1024 bytes/u);
    assert.equal((await readFile(output)).length, 1024);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('link evidence capture rejects failing commands', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-link-capture-'));
  try {
    const output = path.join(dir, 'failure.txt');
    await assert.rejects(capture(1024, output, process.execPath,
      ['-e', 'process.exit(7)']), /exited 7/u);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
