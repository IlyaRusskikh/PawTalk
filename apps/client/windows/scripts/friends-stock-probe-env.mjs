// Isolate only inherited Node/native-loader selectors in the unpublished
// installed Friends qualification child. This does not mutate Paw's process
// environment or Community startup.
const nativeLoaderSelectors = new Set([
  '@SIGNALAPP/LIBSIGNAL_CLIENT_WIN32_PREBUILD',
  '@SIGNALAPP/LIBSIGNAL_CLIENT_PREBUILD',
  'PREBUILDS_ONLY', 'NPM_CONFIG_ARCH', 'NPM_CONFIG_PLATFORM',
  'LIBC', 'ARM_VERSION', 'NODE_PATH', 'NODE_OPTIONS',
]);

export function friendsStockProbeEnv(inherited, additions = {}) {
  const clean = { ...inherited };
  for (const key of Object.keys(clean)) {
    if (nativeLoaderSelectors.has(key.toUpperCase())) delete clean[key];
  }
  return { ...clean, ...additions };
}
