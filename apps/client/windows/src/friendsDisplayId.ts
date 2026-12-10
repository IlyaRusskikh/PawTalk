// Display only. Authentication, lookup and copy use the original ID.
export function shortFriendsId(id: string): string {
  return /^[0-9a-f]{64}$/.test(id) ? `${id.slice(0, 8)}…${id.slice(-8)}` : id;
}
