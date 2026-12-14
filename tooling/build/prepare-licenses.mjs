// Preserve runtime notices when Vite bundles frontend dependencies.
import { createHash } from 'node:crypto';
import { readFile, readdir, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

// These upstream files are additional notices, not substitutes for the package's
// license text or a native link-time dependency inventory. Review on version bump.
const nestedAcknowledgments = new Map([
  ['@signalapp/libsignal-client', {
    version: '0.108.7', source: 'dist/acknowledgments.md', output: 'libsignal-client-acknowledgments.md',
  }],
]);

export async function prepareRuntimeLicenses(projectRoot) {
  const lock = JSON.parse(await readFile(path.join(projectRoot, 'package-lock.json'), 'utf8'));
  const parts = ['Runtime dependency licenses and notices\nGenerated from package-lock.json by scripts/prepare-licenses.mjs.\n'];
  const acknowledgments = new Map();
  const devSignal = lock.packages['node_modules/@signalapp/libsignal-client'];
  if (devSignal?.dev) {
    const nested = nestedAcknowledgments.get('@signalapp/libsignal-client');
    const folder = path.join(projectRoot, 'node_modules/@signalapp/libsignal-client');
    const pkg = JSON.parse(await readFile(path.join(folder, 'package.json'), 'utf8'));
    if (pkg.name !== '@signalapp/libsignal-client' || pkg.version !== devSignal.version || pkg.version !== nested.version) {
      throw new Error('Review dev-only libsignal package version and acknowledgments');
    }
    const [upstream, retained] = await Promise.all([
      readFile(path.join(folder, nested.source)),
      readFile(path.join(projectRoot, 'licenses', nested.output)),
    ]);
    if (!upstream.length || !upstream.equals(retained)) {
      throw new Error('Dev-only libsignal acknowledgments differ from installed upstream bytes');
    }
  }
  for (const [dir, entry] of Object.entries(lock.packages).sort(([a], [b]) => a.localeCompare(b, 'en'))) {
    if (!dir || entry.link || !dir.startsWith('node_modules/') || entry.dev || entry.devOptional) continue;
    // The pinned libsignal platform packages are mutually exclusive npm
    // optionals. Emit the same reviewed grant on every build host so the
    // checked-in license archive does not depend on Windows/Linux/macOS.
    if (/^node_modules\/@signalapp\/libsignal-client-(?:darwin|linux|win32)$/u.test(dir)) {
      const name = dir.slice('node_modules/'.length);
      const basename = name.slice('@signalapp/'.length);
      if (!entry.optional || entry.version !== '0.108.7' || entry.license !== 'AGPL-3.0-only' ||
          entry.resolved !== `https://registry.npmjs.org/@signalapp/${basename}/-/${basename}-0.108.7.tgz`) {
        throw new Error(`Review optional libsignal platform package: ${dir}`);
      }
      const supplement = await readFile(path.join(projectRoot, 'licenses/signalapp__libsignal-client.txt'), 'utf8');
      if (!supplement.length) throw new Error('Empty libsignal license supplement');
      const supplementHash = createHash('sha256').update(supplement).digest('hex');
      parts.push(`\n${'='.repeat(72)}\n${name} ${entry.version}\nLicense: ${entry.license}\nSource: https://github.com/signalapp/libsignal\nOptional platform package; installed only on its matching OS.\nLicense text: licenses/signalapp__libsignal-client.txt (SHA-256 ${supplementHash})`);
      continue;
    }
    const folder = path.join(projectRoot, dir);
    const pkg = JSON.parse(await readFile(path.join(folder, 'package.json'), 'utf8'));
    if (pkg.version !== entry.version) throw new Error(`Run npm ci: ${dir} differs from lockfile`);
    parts.push(`\n${'='.repeat(72)}\n${pkg.name} ${entry.version}\nLicense: ${entry.license}\nSource: ${typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url || pkg.homepage || 'See npm package'}\n`);
    const files = (await readdir(folder)).filter(name => /^(?:licen[cs]e|copying|notice)(?:[.-]|$)/i.test(name)).sort();
    for (const name of files) {
      if ((await stat(path.join(folder, name))).isFile()) parts.push(`\n--- ${name} ---\n${await readFile(path.join(folder, name), 'utf8')}`);
    }
    if (!files.length) {
      // Some upstream npm tarballs put their grant in README or omit its text.
      const readme = (await readdir(folder)).find(name => /^readme(?:\.md)?$/i.test(name));
      if (readme) parts.push(`\n--- Upstream ${readme} ---\n${await readFile(path.join(folder, readme), 'utf8')}`);
      const supplementName = pkg.name.startsWith('@signalapp/libsignal-client') && pkg.version === '0.108.7'
        ? 'signalapp__libsignal-client.txt'
        : `${pkg.name.replaceAll('/', '__').replaceAll('@', '')}.txt`;
      const supplement = path.join(projectRoot, 'licenses', supplementName);
      try { parts.push(`\n--- Supplemental license ---\n${await readFile(supplement, 'utf8')}`); }
      catch (error) { if (error.code !== 'ENOENT') throw error; throw new Error(`Missing license supplement: ${pkg.name}`); }
    }
    const nested = nestedAcknowledgments.get(pkg.name);
    if (nested) {
      if (pkg.version !== nested.version) throw new Error(`Review nested acknowledgments for ${pkg.name} ${pkg.version}`);
      const source = path.join(folder, nested.source);
      let bytes;
      try { bytes = await readFile(source); }
      catch (error) { if (error.code !== 'ENOENT') throw error; throw new Error(`Missing nested acknowledgments: ${pkg.name}/${nested.source}`); }
      if (!bytes.length) throw new Error(`Empty nested acknowledgments: ${pkg.name}/${nested.source}`);
      acknowledgments.set(nested.output, bytes);
      const digest = createHash('sha256').update(bytes).digest('hex');
      parts.push(`\nAcknowledgments: licenses/${nested.output} (unmodified upstream bytes from ${nested.source}; SHA-256 ${digest})\n`);
    }
  }
  const output = parts.join('\n').replaceAll('\r\n', '\n').split('\n').map(line => line.trimEnd()).join('\n').trimEnd() + '\n';
  // The checked-in acknowledgment copy also supports isolated QA while the
  // candidate remains dev-only. A production-only generation must not delete it.
  for (const [name, bytes] of acknowledgments) {
    await writeFile(path.join(projectRoot, 'licenses', name), bytes);
  }
  await writeFile(path.join(projectRoot, 'licenses/npm-runtime.txt'), output);
  return output;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await prepareRuntimeLicenses(root);
  console.log('Runtime dependency notices ready.');
}
