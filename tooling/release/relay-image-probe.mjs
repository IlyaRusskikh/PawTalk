// Execute one bounded check against the prepared OCI index, without admission.
// The EAR-24 installed recovery fixture rebuilds its own image and cannot prove
// that this exact release index passed its full recovery scenario.
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { pendingRelayQualification, validatePendingRelayQualification } from './relay-qualification.mjs';

const image = 'ghcr.io/ilyarusskikh/pawtalk-server';
const checkId = 'linux-exact-image-wipe-protocol';
const sha256 = value => createHash('sha256').update(value).digest('hex');

export function exactIndexDigest(raw) {
  const index = JSON.parse(raw);
  if (!Array.isArray(index.manifests) ||
      JSON.stringify(index.manifests.map(item => item.platform?.architecture).filter(arch => arch !== 'unknown').sort()) !==
      JSON.stringify(['amd64', 'arm64']) ||
      index.manifests.some(item => !/^sha256:[a-f0-9]{64}$/.test(item.digest ?? ''))) {
    throw Error('Incomplete or invalid prepared OCI index');
  }
  return 'sha256:' + sha256(raw);
}

export function exactImageObservation({indexRaw, registryRaw, runtime, sourceSha, sourceRun, sourceAttempt}) {
  const imageDigest = exactIndexDigest(indexRaw);
  if (!Buffer.from(indexRaw).equals(Buffer.from(registryRaw))) throw Error('Local registry changed prepared OCI index bytes');
  if (!/^[a-f0-9]{40}$/.test(sourceSha) || !Number.isSafeInteger(sourceRun) || sourceRun < 1 ||
      !Number.isSafeInteger(sourceAttempt) || sourceAttempt < 1 ||
      !Number.isInteger(runtime?.status) || typeof runtime.stdout !== 'string' || typeof runtime.stderr !== 'string') {
    throw Error('Invalid exact-image probe evidence');
  }
  const result = runtime.status === 0 && runtime.stdout === 'pawtalk-relay-wipe-v1\n' && runtime.stderr === '' ? 'pass' : 'fail';
  const evidence = {schema: 1, kind: 'pawtalk-relay-exact-image-probe', image, imageDigest,
    sourceSha, sourceRun, sourceAttempt, checkId,
    command: ['/pawtalk', 'serve', 'relay-wipe-protocol'], result,
    exitCode: runtime.status, stdout: runtime.stdout, stderr: runtime.stderr};
  const bytes = Buffer.from(JSON.stringify(evidence) + '\n');
  const observation = {id: checkId, result, imageDigest, sourceSha, sourceRun, sourceAttempt,
    evidenceSha256: sha256(bytes)};
  return {evidence, bytes, observation};
}

export function verifyExactImageEvidence(receipt, rawEvidence) {
  const pending = validatePendingRelayQualification(receipt);
  const check = pending.checks.find(item => item.id === checkId);
  if (check.result === 'missing' || sha256(rawEvidence) !== check.evidenceSha256) {
    throw Error('Missing or changed exact-image evidence');
  }
  const evidence = JSON.parse(rawEvidence);
  if (evidence?.schema !== 1 || evidence.kind !== 'pawtalk-relay-exact-image-probe' ||
      evidence.image !== image || evidence.imageDigest !== pending.imageDigest || evidence.checkId !== checkId ||
      evidence.sourceSha !== check.sourceSha || evidence.sourceRun !== check.sourceRun ||
      evidence.sourceAttempt !== check.sourceAttempt || evidence.result !== check.result ||
      JSON.stringify(evidence.command) !== JSON.stringify(['/pawtalk', 'serve', 'relay-wipe-protocol']) ||
      !Number.isInteger(evidence.exitCode) || typeof evidence.stdout !== 'string' || typeof evidence.stderr !== 'string' ||
      (evidence.exitCode === 0 && evidence.stdout === 'pawtalk-relay-wipe-v1\n' && evidence.stderr === '' ? 'pass' : 'fail') !== evidence.result) {
    throw Error('Invalid exact-image runtime result');
  }
  return evidence;
}

const execute = (command, args, options = {}) => execFileSync(command, args,
  {encoding: 'utf8', windowsHide: true, maxBuffer: 8 * 1024 * 1024, ...options}).trim();

async function main() {
  if (process.platform !== 'linux') throw Error('Exact-image probe requires a Linux Docker host');
  const sourceSha = process.env.GITHUB_SHA;
  const sourceRun = Number(process.env.GITHUB_RUN_ID);
  const sourceAttempt = Number(process.env.GITHUB_RUN_ATTEMPT);
  const archive = path.resolve(process.argv[2] || 'release/server/server-image.tar');
  const output = path.resolve(process.argv[3] || 'release/relay-qualification');
  const indexRaw = execFileSync('skopeo', ['inspect', '--raw', `oci-archive:${archive}`]);
  const imageDigest = exactIndexDigest(indexRaw);
  await mkdir(output, {recursive: true});
  await writeFile(path.join(output, 'pending.json'),
    JSON.stringify(pendingRelayQualification({imageDigest, protocol: 3})) + '\n');
  const name = 'pawtalk-relay-probe-' + randomUUID();
  let started = false;
  let originalError;
  try {
    execute('docker', ['run', '-d', '--name', name, '-p', '127.0.0.1::5000', 'registry:3']);
    started = true;
    const portBinding = execute('docker', ['port', name, '5000/tcp']);
    if (!/^127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(portBinding)) throw Error('Registry is not bound to loopback');
    const address = portBinding;
    let ready = false;
    for (let attempt = 0; attempt < 50; attempt++) {
      try {
        const response = await fetch(`http://${address}/v2/`, {signal: AbortSignal.timeout(1000)});
        if (response.status === 200) { ready = true; break; }
      } catch { /* bounded startup retry */ }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (!ready) throw Error('Disposable local registry did not become ready');
    const tag = `${address}/pawtalk-server:qualification`;
    execute('skopeo', ['copy', '--all', '--preserve-digests', '--dest-tls-verify=false',
      `oci-archive:${archive}`, `docker://${tag}`]);
    const registryRaw = execFileSync('skopeo', ['inspect', '--tls-verify=false', '--raw', `docker://${tag}`]);
    if (!indexRaw.equals(registryRaw)) throw Error('Local registry changed prepared OCI index bytes');
    const pinned = `${address}/pawtalk-server@${imageDigest}`;
    execute('docker', ['pull', pinned]);
    const result = spawnSync('docker', ['run', '--pull=never', '--rm', '--network', 'none', '--read-only',
      '--memory', '128m', '--pids-limit', '32', '--entrypoint', '/pawtalk', pinned,
      'serve', 'relay-wipe-protocol'], {encoding: 'utf8', windowsHide: true, timeout: 30000,
      maxBuffer: 8 * 1024});
    if (result.error || result.signal) throw Error('Exact-image runtime probe did not complete');
    const {evidence, bytes, observation} = exactImageObservation({indexRaw, registryRaw,
      runtime: {status: result.status, stdout: result.stdout, stderr: result.stderr},
      sourceSha, sourceRun, sourceAttempt});
    const receipt = pendingRelayQualification({imageDigest, protocol: 3, observations: [observation]});
    verifyExactImageEvidence(receipt, bytes);
    await writeFile(path.join(output, 'evidence.json'), bytes);
    await writeFile(path.join(output, 'pending.json'), JSON.stringify(receipt) + '\n');
    console.log(`Recorded ${evidence.result} for ${observation.id} at ${imageDigest}; Relay qualification remains ${receipt.status}`);
    if (evidence.result !== 'pass') throw Error('Prepared OCI image failed exact runtime probe');
  } catch (error) {
    originalError = error;
    throw error;
  } finally {
    if (started) {
      try { execute('docker', ['rm', '-f', name]); }
      catch (cleanupError) {
        if (originalError) console.error('Disposable registry cleanup failed:', cleanupError.message);
        else throw cleanupError;
      }
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
