export const defaultFriendRequestPolicy = 'community-members';

// A proof kind is supplied only by the trusted contact verifier. An invitation
// code must be current and targeted. A Community proof requires a currently
// visible member with permission to discover the recipient. The settings store
// supplies the default on a confirmed first use; a failed settings read denies.
export function permitsFriendRequest({ policy, blocked, proofKind }) {
  if (blocked !== false) return false;
  if (policy === 'community-members') {
    return proofKind === 'visible-community-member' || proofKind === 'targeted-friend-code';
  }
  return policy === 'codes-only' && proofKind === 'targeted-friend-code';
}
