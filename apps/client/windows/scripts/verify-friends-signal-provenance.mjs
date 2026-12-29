import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Manual Client qualification only. The npm lock pins the tarball; this gate
// checks that its exact Win32 x64 prebuild was attested by Signal's release
// workflow at the reviewed source commit. It does not prove reproducibility.
const binarySha256 = '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3';
const sourceCommit = '68ba4f58a6c41553ac31c955d34d961b181e062b';
const sourceRef = 'refs/tags/v0.108.7';
const signer = `https://github.com/signalapp/libsignal/.github/workflows/npm.yml@${sourceRef}`;
const sourceRun = 'https://github.com/signalapp/libsignal/actions/runs/45475493216/attempts/1';
const expectedImports = Object.freeze({ imports: [
  'ADVAPI32.DLL', 'API-MS-WIN-CORE-SYNCH-L1-2-0.DLL', 'BCRYPT.DLL',
  'BCRYPTPRIMITIVES.DLL', 'CRYPT32.DLL', 'KERNEL32.DLL', 'NTDLL.DLL', 'WS2_32.DLL',
], delayImports: [] });

function inspectPEImports(bytes) {
  const u16 = at => { assert.ok(at >= 0 && at + 2 <= bytes.length, 'Truncated PE'); return bytes.readUInt16LE(at); };
  const u32 = at => { assert.ok(at >= 0 && at + 4 <= bytes.length, 'Truncated PE'); return bytes.readUInt32LE(at); };
  assert.equal(bytes.toString('ascii', 0, 2), 'MZ', 'Signal prebuild is not a PE file');
  const pe = u32(0x3c);
  assert.equal(bytes.toString('ascii', pe, pe + 4), 'PE\0\0', 'Signal PE signature differs');
  assert.equal(u16(pe + 4), 0x8664, 'Signal prebuild is not x64');
  const sectionsCount = u16(pe + 6);
  const optionalSize = u16(pe + 20);
  const optional = pe + 24;
  assert.equal(u16(optional), 0x20b, 'Signal prebuild is not PE32+');
  assert.ok(optional + optionalSize <= bytes.length && optionalSize >= 120, 'Invalid Signal PE optional header');
  const sectionStart = optional + optionalSize;
  assert.ok(sectionsCount > 0 && sectionsCount <= 96 && sectionStart + sectionsCount * 40 <= bytes.length,
    'Invalid Signal PE section table');
  const sections = Array.from({ length: sectionsCount }, (_, index) => {
    const at = sectionStart + index * 40;
    return { virtualSize: u32(at + 8), virtualAddress: u32(at + 12), rawSize: u32(at + 16), rawOffset: u32(at + 20) };
  });
  function offsetOf(rva, size) {
    assert.ok(Number.isSafeInteger(rva) && rva > 0 && size > 0, 'Invalid Signal PE RVA');
    const matches = sections.filter(section => rva >= section.virtualAddress &&
      rva + size <= section.virtualAddress + Math.max(section.virtualSize, section.rawSize) &&
      rva + size - section.virtualAddress <= section.rawSize);
    assert.equal(matches.length, 1, 'Signal PE RVA does not map to one raw section');
    const offset = matches[0].rawOffset + rva - matches[0].virtualAddress;
    assert.ok(offset + size <= bytes.length, 'Signal PE RVA exceeds file');
    return offset;
  }
  function nameAt(rva) {
    const at = offsetOf(rva, 1);
    const end = bytes.indexOf(0, at);
    assert.ok(end > at && end - at <= 260, 'Invalid Signal imported DLL name');
    const name = bytes.toString('ascii', at, end).toUpperCase();
    assert.match(name, /^[A-Z0-9_.-]+\.DLL$/u, 'Invalid Signal imported DLL name');
    return name;
  }
  function directory(index) {
    assert.ok(u32(optional + 108) > index, 'Signal PE import directory missing');
    const at = optional + 112 + index * 8;
    assert.ok(at + 8 <= optional + optionalSize, 'Signal PE directory exceeds optional header');
    return { rva: u32(at), size: u32(at + 4) };
  }
  function names(index, stride, nameOffset, attrsOffset) {
    const entry = directory(index);
    if (!entry.rva && !entry.size) return [];
    assert.ok(entry.rva && entry.size >= stride && entry.size <= 64 * 1024, 'Invalid Signal PE import table');
    const found = [];
    let terminated = false;
    for (let at = 0; at + stride <= entry.size; at += stride) {
      const offset = offsetOf(entry.rva + at, stride);
      const descriptor = bytes.subarray(offset, offset + stride);
      if (descriptor.every(value => value === 0)) { terminated = true; break; }
      if (attrsOffset !== undefined) assert.equal(u32(offset + attrsOffset), 1, 'Unsupported Signal delay import address mode');
      found.push(nameAt(u32(offset + nameOffset)));
    }
    assert.ok(terminated, 'Signal PE import table is unterminated');
    return found;
  }
  return Object.freeze({ imports: [...new Set(names(1, 20, 12))].sort(),
    delayImports: [...new Set(names(13, 32, 4, 0))].sort() });
}

async function fetchBundle() {
  const url = `https://api.github.com/repos/signalapp/libsignal/attestations/sha256:${binarySha256}`;
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20_000),
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'PawTalk-Friends-source-qualification' } });
  assert.equal(response.status, 200, 'Signal attestation API unavailable');
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    assert.ok(length <= 256 * 1024, 'Signal attestation response exceeds bound');
    chunks.push(chunk);
  }
  const records = JSON.parse(Buffer.concat(chunks).toString('utf8')).attestations;
  assert.ok(Array.isArray(records) && records.length === 1 && records[0]?.bundle,
    'Signal attestation bundle is missing or ambiguous');
  return records[0].bundle;
}

function assertVerifiedSignalAttestation(verified) {
  assert.equal(verified?.length, 1, 'Signal attestation verification is ambiguous');
  const result = verified[0].verificationResult;
  const certificate = result?.signature?.certificate;
  // The run in the workflow-controlled statement is not sufficient on its
  // own. Pin the run encoded in the verified GitHub OIDC certificate too.
  assert.equal(certificate?.runInvocationURI, sourceRun, 'Signal certificate run differs');
  const statement = result?.statement;
  assert.equal(statement?.predicateType, 'https://slsa.dev/provenance/v1');
  assert.deepEqual(statement.subject, [{ name: '@signalapp+libsignal-client.node',
    digest: { sha256: binarySha256 } }]);
  assert.equal(statement.predicate?.runDetails?.metadata?.invocationId, sourceRun);
  assert.deepEqual(statement.predicate?.buildDefinition?.resolvedDependencies, [{
    uri: `git+https://github.com/signalapp/libsignal@${sourceRef}`,
    digest: { gitCommit: sourceCommit },
  }]);
}

function verifySignalAttestationCommand(binary, bundleFile, directory, spawn = spawnSync) {
  const args = ['attestation', 'verify', binary, '--bundle', bundleFile,
    '--repo', 'signalapp/libsignal', '--cert-identity', signer, '--source-digest', sourceCommit,
    '--source-ref', sourceRef, '--format', 'json'];
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const result = spawn('gh', args, { encoding: 'utf8', windowsHide: true,
      timeout: 30_000, maxBuffer: 1024 * 1024,
      env: { ...process.env, GH_CONFIG_DIR: directory, GH_HOST: 'github.com' } });
    // A timed-out verifier has supplied no trustworthy result. Retry the
    // identical pinned bundle once; every non-network failure remains fatal.
    if (result.error?.code === 'ETIMEDOUT' && attempt === 0) continue;
    if (result.error) throw result.error;
    assert.equal(result.status, 0, `Signal release attestation failed: ${result.stderr}`);
    const verified = JSON.parse(result.stdout);
    assertVerifiedSignalAttestation(verified);
    return verified;
  }
  throw new Error('Signal release attestation verification did not complete');
}

async function verify(binary) {
  assert.ok(path.isAbsolute(binary), 'Use the absolute pinned Signal prebuild path');
  const bytes = await readFile(binary);
  assert.equal(createHash('sha256').update(bytes).digest('hex'), binarySha256,
    'Signal prebuild differs from the attested npm byte');
  const inventory = inspectPEImports(bytes);
  assert.deepEqual(inventory, expectedImports, 'Signal Win32 dynamic import inventory differs');
  const directory = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-signal-attestation-'));
  try {
    const bundleFile = path.join(directory, 'bundle.json');
    await writeFile(bundleFile, JSON.stringify(await fetchBundle()));
    verifySignalAttestationCommand(binary, bundleFile, directory);
    console.log(JSON.stringify({ result: 'FRIENDS_SIGNAL_ATTESTED_PREBUILD_PASS', binarySha256,
      signer, sourceCommit, sourceRun, ...inventory }));
  } finally {
    assert.equal(path.dirname(directory), path.resolve(os.tmpdir()));
    assert.ok(path.basename(directory).startsWith('pawtalk-signal-attestation-'));
    await rm(directory, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await verify(process.argv[2]);
}

export { assertVerifiedSignalAttestation, inspectPEImports, verify, verifySignalAttestationCommand };
