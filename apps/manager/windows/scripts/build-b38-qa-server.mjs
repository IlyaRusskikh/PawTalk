// Disposable installed-Server fixture. Never feeds a public package or release.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { serverDefinition } from '../../../../tooling/build/server-core.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');

export async function buildB38InstalledQAServer({ root, directory, ordinaryArchive, dm03 = false }) {
  if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
      process.env.PAWTALK_FRIENDS_STOCK_QA !== 'qualified-native-candidate') {
    throw Error('B38 installed QA Server is restricted to the unpublished hosted candidate');
  }
  const definition = await serverDefinition(root);
  const go = process.env.PAWTALK_GO || 'go';
  const version = spawnSync(go, ['version'], { encoding: 'utf8', windowsHide: true });
  if (version.error || version.status !== 0 || !version.stdout.includes(`go${definition.goVersion} `)) {
    throw Error(`B38 QA Server requires Go ${definition.goVersion}`);
  }
  const source = path.join(root, 'apps/server');
  const stage = path.join(directory, 'b38-qa-server');
  await mkdir(stage);
  execFileSync('tar.exe', ['-xf', ordinaryArchive, '-C', stage], { windowsHide: true });
  const binary = path.join(stage, 'pawtalk-server.exe');
  const tags = dm03 ? 'pawtalk_b38_qa,pawtalk_dm03_qa' : 'pawtalk_b38_qa';
  execFileSync(go, ['build', '-trimpath', '-buildvcs=false', `-tags=${tags}`,
    '-o', binary, '.'], { cwd: source, stdio: 'inherit', windowsHide: true,
    env: { ...process.env, CGO_ENABLED: '0', GOOS: 'windows', GOARCH: 'amd64',
      GOAMD64: 'v1', GOTOOLCHAIN: 'local', GOWORK: 'off', GOFLAGS: '' } });
  const info = execFileSync(go, ['version', '-m', binary], { encoding: 'utf8', windowsHide: true });
  if (!info.split('\n').some(line => line.trim() === `build\t-tags=${tags}`)) {
    throw Error('Installed QA Server is missing its exact compile-time qualification tags');
  }
  const after = await serverDefinition(root);
  if (after.sourceSha256 !== definition.sourceSha256) {
    throw Error('B38 QA Server source changed during fixture build');
  }
  const archive = path.join(directory, 'PawTalk.Server.B38-QA.windows-x64.zip');
  execFileSync('tar.exe', ['-a', '-cf', archive, '-C', stage,
    'pawtalk-server.exe', 'livekit-server.exe', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
    'GO-LICENSE', 'LIVEKIT-LICENSE', 'GO-DEPENDENCIES-LICENSE'],
  { windowsHide: true });
  const bytes = await readFile(archive);
  const artifact = { sourceSha256: definition.sourceSha256,
    qaTag: tags, apiSha256: hash(await readFile(binary)), archiveSha256: hash(bytes) };
  await writeFile(path.join(directory, 'b38-qa-provenance.json'), JSON.stringify(artifact) + '\n');
  return bytes;
}
