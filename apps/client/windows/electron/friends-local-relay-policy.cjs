'use strict';

const { isIP } = require('node:net');

const originPattern = /^https:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::[1-9]\d{0,4})?$/;
const invitationPattern = /^pawtalk:\/\/(\d{1,3}(?:\.\d{1,3}){3}):([1-9]\d{0,4})\/([a-f0-9]{64})(?:\/v3)?$/;

// Deliberate, literal RFC1918 addresses only. The public Relay address policy
// remains independent. Loopback needs an authenticated owned-child context.
function readExplicitLANRelayOrigin(origin) {
  const match = typeof origin === 'string' && originPattern.exec(origin);
  if (!match || isIP(match[1]) !== 4) return null;
  const [first, second] = match[1].split('.').map(Number);
  if (first !== 10 && (first !== 172 || second < 16 || second > 31) && (first !== 192 || second !== 168)) return null;
  try {
    const parsed = new URL(origin);
    if (parsed.origin !== origin || parsed.hostname !== match[1]) return null;
    return Object.freeze({ origin, hostname: parsed.hostname, port: Number(parsed.port || 443), family: 4 });
  } catch {
    return null;
  }
}

function readExplicitLANCommunityAddress(address) {
  const match = typeof address === 'string' && invitationPattern.exec(address);
  if (!match || match[0] !== address || Number(match[2]) > 65535) return null;
  const origin = `https://${match[1]}${match[2] === '443' ? '' : ':' + match[2]}`;
  if (!readExplicitLANRelayOrigin(origin)) return null;
  return Object.freeze({ origin, tlsFingerprint: match[3] });
}

function sameExplicitLANCommunity(left, right) {
  return Boolean(left && right && ['serverId', 'address', 'origin', 'tlsFingerprint', 'cutoverDigest', 'anchorDigest'].every(field =>
    left[field] === right[field]) && left.trust?.ownerProfileId === right.trust?.ownerProfileId &&
    left.trust?.ownerDeviceId === right.trust?.ownerDeviceId);
}

module.exports = { readExplicitLANRelayOrigin, readExplicitLANCommunityAddress, sameExplicitLANCommunity };
