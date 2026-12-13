import assert from 'node:assert/strict';
import test from 'node:test';
import { friendsStockProbeEnv } from '../scripts/friends-stock-probe-env.mjs';

test('installed Friends probes cannot inherit native-loader or Node preload overrides', () => {
  const inherited = { PATH: 'ordinary-path', PAWTALK_FRIENDS_STOCK_QA: 'qualified-native-candidate',
    '@SIGNALAPP/LIBSIGNAL_CLIENT_WIN32_PREBUILD': 'outside',
    '@signalapp/libsignal_client_prebuild': 'outside',
    PREBUILDS_ONLY: '1', npm_config_arch: 'arm64', npm_config_platform: 'linux',
    LIBC: 'musl', ARM_VERSION: '7', NODE_PATH: 'outside', NODE_OPTIONS: '--require outside' };
  const clean = friendsStockProbeEnv(inherited, { ELECTRON_RUN_AS_NODE: '1' });
  assert.deepEqual(clean, { PATH: 'ordinary-path',
    PAWTALK_FRIENDS_STOCK_QA: 'qualified-native-candidate', ELECTRON_RUN_AS_NODE: '1' });
  assert.equal(inherited.NODE_OPTIONS, '--require outside');
});
