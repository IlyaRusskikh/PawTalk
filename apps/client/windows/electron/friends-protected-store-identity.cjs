'use strict';

const identities = new WeakMap();

function registerFriendsStoreScope(scopedStore, identity) {
  identities.set(scopedStore, identity);
}

// Different jobs on the same unlocked lease share a token. The token grants
// no storage access and is discarded when that lease and its jobs are released.
function friendsProtectedStoreIdentity(storage) {
  return identities.get(storage) ?? storage;
}

module.exports = { registerFriendsStoreScope, friendsProtectedStoreIdentity };
