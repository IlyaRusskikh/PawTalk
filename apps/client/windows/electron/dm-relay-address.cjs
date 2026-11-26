const { BlockList, isIP } = require('node:net');
const { serverURL } = require('./address.cjs');

const originPattern = /^https:\/\/(\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::[1-9][0-9]{0,4})?\/?$/i;
const maxOriginLength = 'https://'.length + 253 + ':65535/'.length;
const maxResolverAnswers = 64;

// Special-use DNS names and common private namespaces.
// https://www.iana.org/assignments/special-use-domain-names/
const reservedDomains = [
  'alt', 'arpa', 'example', 'example.com', 'example.net', 'example.org',
  'home', 'internal', 'invalid', 'lan', 'local', 'localdomain', 'localhost', 'onion', 'test',
];

// Automatic relays use ordinary unicast. Exclude special-purpose allocations,
// including anycast exceptions inside the protocol-assignment blocks.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
const blockedIPv4 = new BlockList();
for (const [network, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.31.196.0', 24], ['192.52.193.0', 24], ['192.88.99.0', 24],
  ['192.168.0.0', 16], ['192.175.48.0', 24], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) {
  blockedIPv4.addSubnet(network, bits, 'ipv4');
}
// Azure uses this publicly numbered virtual IP for its internal platform.
// https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16
blockedIPv4.addAddress('168.63.129.16', 'ipv4');

// This allow range also excludes mapped, translation and local addresses.
// https://www.iana.org/assignments/ipv6-address-space/
const unicastIPv6 = new BlockList();
unicastIPv6.addSubnet('2000::', 3, 'ipv6');
// https://www.iana.org/assignments/iana-ipv6-special-registry/
const blockedIPv6 = new BlockList();
for (const [network, bits] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['2620:4f:8000::', 48],
  ['3ffe::', 16], ['3fff::', 20],
]) {
  blockedIPv6.addSubnet(network, bits, 'ipv6');
}

function relayAddressError(code, message) {
  return Object.assign(new Error(message), { code });
}

function isPublicRelayAddress(address, family) {
  if (family === 4) return !blockedIPv4.check(address, 'ipv4');
  return family === 6 && unicastIPv6.check(address, 'ipv6') && !blockedIPv6.check(address, 'ipv6');
}

function parseAutomaticRelayOrigin(value) {
  const invalid = () => relayAddressError('DM_RELAY_INVALID_ORIGIN', 'Invalid relay origin');
  if (typeof value !== 'string' || value.length > maxOriginLength || /[^\x21-\x7e]/.test(value)) {
    throw invalid();
  }
  // Check the original syntax before the URL parser can normalize it.
  const match = originPattern.exec(value);
  if (!match) throw invalid();

  let url;
  try {
    url = new URL(serverURL(value));
  } catch {
    throw invalid();
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const family = isIP(hostname);
  const rawHostname = match[1].toLowerCase();
  if (rawHostname.startsWith('[')) {
    if (isIP(rawHostname.slice(1, -1)) !== 6) throw invalid();
  } else if (rawHostname !== hostname) {
    // Refuse alternate numeric IPv4 spellings and parser-rewritten names.
    throw invalid();
  }
  const isPublic = family
    ? isPublicRelayAddress(hostname, family)
    : hostname.includes('.') && !reservedDomains.some(domain => hostname === domain || hostname.endsWith('.' + domain));
  if (!isPublic) {
    throw relayAddressError('DM_RELAY_NON_PUBLIC', 'Relay host is outside the automatic public address policy');
  }

  return Object.freeze({ origin: url.origin, hostname, port: Number(url.port || 443), family });
}

// Resolve the exact DNS name without search suffixes on every new connection
// attempt and pass every answer here. Dial only returned numeric addresses,
// retaining the origin hostname for TLS and HTTP and verifying the relay pin.
// Literal origins take no DNS answers.
function checkAutomaticRelayTargets(value, answers) {
  const target = parseAutomaticRelayOrigin(value);
  const invalidAnswers = () => relayAddressError('DM_RELAY_INVALID_ANSWERS', 'Invalid relay address list');

  if (target.family) {
    if (answers !== undefined) throw invalidAnswers();
    const literal = Object.freeze({ address: target.hostname, family: target.family });
    return Object.freeze({ ...target, addresses: Object.freeze([literal]) });
  }
  if (!Array.isArray(answers) || !answers.length || answers.length > maxResolverAnswers) throw invalidAnswers();

  const addresses = new Map();
  for (const entry of answers) {
    const { address, family } = entry ?? {};
    if (typeof address !== 'string' || address.length > 45 || address.includes('%') ||
        (family !== 4 && family !== 6) || isIP(address) !== family) {
      throw invalidAnswers();
    }
    if (!isPublicRelayAddress(address, family)) {
      throw relayAddressError('DM_RELAY_NON_PUBLIC', 'Relay answer is outside the automatic public address policy');
    }
    const canonical = family === 6 ? new URL('https://[' + address + ']').hostname.slice(1, -1) : address;
    if (!addresses.has(canonical)) addresses.set(canonical, Object.freeze({ address: canonical, family }));
  }
  return Object.freeze({ ...target, addresses: Object.freeze([...addresses.values()]) });
}

module.exports = { parseAutomaticRelayOrigin, checkAutomaticRelayTargets };
