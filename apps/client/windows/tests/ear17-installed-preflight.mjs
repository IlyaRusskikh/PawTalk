// Read-only gate for an installed EAR-17 QA run. A matching version number is
// insufficient: a locally installed PawTalk may predate the current source.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const asar = require('@electron/asar');
const tests = path.dirname(fileURLToPath(import.meta.url));
const repository = path.resolve(tests, '../../../..');
const installed = process.env.PAWTALK_EAR17_INSTALLED_ROOT;
if (!installed || !path.isAbsolute(installed)) {
  console.error('UNAVAILABLE: set PAWTALK_EAR17_INSTALLED_ROOT to an isolated installed QA client');
  process.exitCode = 2;
} else {
  const executable = path.join(installed, 'PawTalk.exe');
  const archive = path.join(installed, 'resources', 'app.asar');
  if (!existsSync(executable) || !existsSync(archive)) {
    console.error('UNAVAILABLE: installed executable or app.asar is absent');
    process.exitCode = 2;
  } else {
    const files = [
      'apps/client/windows/electron/main.cjs',
      'apps/client/windows/electron/app-identity.cjs',
      'apps/client/windows/electron/friends-windows-notifications.cjs',
      'apps/client/windows/electron/friends-history-service.cjs',
    ];
    const digest = bytes => createHash('sha256').update(bytes).digest('hex');
    let matched = 0;
    for (const file of files) {
      let packed;
      try { packed = asar.extractFile(archive, file.split('/').join(path.sep)); } catch { /* Older builds may lack the module. */ }
      const current = readFileSync(path.join(repository, file));
      if (!packed || digest(packed) !== digest(current)) {
        console.error(`STALE: ${file} differs from current source or is missing`);
        process.exitCode = 1;
      } else {
        matched++;
      }
    }
    if (matched === files.length) console.log('PASS installed EAR-17 source matches current Main, identity, notification and send boundary');
  }
}
