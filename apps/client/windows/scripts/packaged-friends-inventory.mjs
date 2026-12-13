const signalPackage = /(?:^|\/)node_modules\/@signalapp\/libsignal-client(?:-win32)?(?:\/|$)/;

export function hasUnqualifiedFriendsPackage(entries) {
  return entries.some(name => signalPackage.test(name.replaceAll('\\', '/')));
}
