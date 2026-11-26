import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const {
  parseAutomaticRelayOrigin,
  checkAutomaticRelayTargets,
} = createRequire(import.meta.url)('../electron/dm-relay-address.cjs');

const relay = 'https://relay.pawtalk.dev:18443';
const ipv4 = { address: '8.8.4.4', family: 4 };
const ipv6 = { address: '2606:4700::1111', family: 6 };

test('accepts an HTTPS DNS origin, brackets IPv6, and preserves the relay port', () => {
  assert.deepEqual(parseAutomaticRelayOrigin('https://Relay.PawTalk.dev:18443/'), {
    origin: relay, hostname: 'relay.pawtalk.dev', port: 18443, family: 0,
  });
  assert.deepEqual(parseAutomaticRelayOrigin('https://xn--bcher-kva.pawtalk.dev:443'), {
    origin: 'https://xn--bcher-kva.pawtalk.dev', hostname: 'xn--bcher-kva.pawtalk.dev', port: 443, family: 0,
  });
  assert.deepEqual(checkAutomaticRelayTargets('https://[2606:4700:0000:0:0:0:0:1111]:18443'), {
    origin: 'https://[2606:4700::1111]:18443', hostname: '2606:4700::1111', port: 18443,
    family: 6, addresses: [ipv6],
  });
  assert.deepEqual(checkAutomaticRelayTargets('https://8.8.4.4').addresses, [ipv4]);
  assert.throws(() => checkAutomaticRelayTargets('https://8.8.4.4', [ipv4]), { code: 'DM_RELAY_INVALID_ANSWERS' });
});

test('refuses inputs that URL normalization could rewrite or discard', () => {
  const invalidOrigins = [
    undefined, {}, '', 'http://relay.pawtalk.dev', 'relay.pawtalk.dev',
    'https:/relay.pawtalk.dev', 'https:////relay.pawtalk.dev',
    'https://relay.pawtalk.dev/path', 'https://relay.pawtalk.dev/.',
    'https://relay.pawtalk.dev/dir/..', 'https://relay.pawtalk.dev//',
    'https://relay.pawtalk.dev?', 'https://relay.pawtalk.dev#',
    'https://relay.pawtalk.dev/?x=1', 'https://relay.pawtalk.dev/#',
    'https://@relay.pawtalk.dev', 'https://user:synthetic@relay.pawtalk.dev',
    'https://relay.pawtalk.dev\\', 'https://relay.pawtalk.dev%2f',
    'https://relay.pawtalk.dev.', 'https://relay..pawtalk.dev',
    ' https://relay.pawtalk.dev', 'https://relay.pawtalk.dev\n',
    'https://rel\tay.pawtalk.dev', 'https://bücher.pawtalk.dev',
    'https://relay.pawtalk.dev:', 'https://relay.pawtalk.dev:0443',
    'https://relay.pawtalk.dev:0', 'https://relay.pawtalk.dev:65536',
    'https://127.1', 'https://0177.0.0.1', 'https://2130706433', 'https://0x7f000001',
    'https://0x08080404', 'https://8.8.4.004', 'https://%38.8.4.4',
    'https://2606:4700::1111', 'https://[::1%25ethernet]', 'https://[127.0.0.1]',
    'https://' + 'a'.repeat(254) + '.dev',
  ];
  for (const origin of invalidOrigins) {
    assert.throws(() => parseAutomaticRelayOrigin(origin), { code: 'DM_RELAY_INVALID_ORIGIN' }, JSON.stringify(origin));
  }
});

test('refuses reserved, local and single-label hostnames before any lookup', () => {
  for (const host of [
    'localhost', 'loopback.localhost', 'server', 'server.local', 'server.lan',
    'device.home.arpa', 'resolver.arpa', 'metadata.google.internal', 'relay.test',
    'relay.example.net', 'relay.invalid', 'relay.onion', 'relay.alt',
  ]) {
    assert.throws(() => parseAutomaticRelayOrigin('https://' + host), { code: 'DM_RELAY_NON_PUBLIC' }, host);
  }
  assert.equal(parseAutomaticRelayOrigin('https://notlocalhost.pawtalk.dev').hostname, 'notlocalhost.pawtalk.dev');
});

test('refuses non-public resolution answers and direct IP literals', () => {
  const blockedV4 = [
    '0.0.0.1', '10.0.0.10', '100.100.100.200', '127.255.0.1', '168.63.129.16',
    '169.254.169.254', '172.31.255.255', '192.0.0.9', '192.0.2.3', '192.31.196.1',
    '192.52.193.1', '192.88.99.2', '192.168.5.1', '192.175.48.1',
    '198.19.0.1', '198.51.100.2', '203.0.113.3', '224.0.0.1', '255.255.255.255',
  ];
  const blockedV6 = [
    '::', '::1', '::169.254.169.254', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe',
    '::ffff:8.8.4.4', '64:ff9b::a9fe:a9fe', '64:ff9b:1::c0a8:1',
    '100::1', '100:0:0:1::1', '2001::1', '2001:2::1', '2001:db8::1', '2002:7f00:1::',
    '2620:4f:8000::1', '3ffe::1', '3fff:fff::1', '5f00::1',
    'fc00::1', 'fd00:ec2::254', 'fe80::1', 'fec0::1', 'ff02::1',
  ];
  for (const [family, blocked] of [[4, blockedV4], [6, blockedV6]]) {
    for (const address of blocked) {
      const literal = family === 6 ? '[' + address + ']' : address;
      assert.throws(() => parseAutomaticRelayOrigin('https://' + literal), { code: 'DM_RELAY_NON_PUBLIC' }, address);
      assert.throws(() => checkAutomaticRelayTargets(relay, [ipv4, { address, family }]), { code: 'DM_RELAY_NON_PUBLIC' }, address);
    }
  }
  assert.equal(parseAutomaticRelayOrigin('https://172.32.0.1').family, 4);
  assert.equal(parseAutomaticRelayOrigin('https://[2001:4860::8888]').family, 6);
});

test('rejects an incomplete or malformed resolution and validates the last answer', () => {
  const malformedAnswers = [
    undefined, null, [], {}, [ipv4, undefined], [ipv4, null], [ipv4, , ipv6],
    [ipv4, { address: '8.8.4.4', family: 6 }],
    [ipv4, { address: '2606:4700::1111', family: '6' }],
    [ipv4, { address: '8.8.004.4', family: 4 }],
    [ipv4, { address: '2606:4700::1111%3', family: 6 }],
    [ipv4, { address: '[2606:4700::1111]', family: 6 }],
    [ipv4, { address: 'another.pawtalk.dev', family: 4 }],
    Array(65).fill(ipv4),
  ];
  for (const answers of malformedAnswers) {
    assert.throws(() => checkAutomaticRelayTargets(relay, answers), { code: 'DM_RELAY_INVALID_ANSWERS' });
  }
});

test('returns only exact checked numeric addresses as an immutable snapshot', () => {
  const mutable = { ...ipv4 };
  const answers = [mutable, { ...ipv6, address: '2606:4700:0:0:0:0:0:1111', extra: 'ignored' }, ipv6];
  const checked = checkAutomaticRelayTargets(relay, answers);
  assert.deepEqual(checked, { origin: relay, hostname: 'relay.pawtalk.dev', port: 18443, family: 0, addresses: [ipv4, ipv6] });

  mutable.address = '127.0.0.1';
  answers.push({ address: '192.168.0.1', family: 4 });
  assert.deepEqual(checked.addresses, [ipv4, ipv6]);
  assert.throws(() => { checked.addresses[0].address = '127.0.0.1'; }, TypeError);
  assert.throws(() => { checked.addresses.push(mutable); }, TypeError);
  assert.throws(() => { checked.hostname = 'localhost'; }, TypeError);

  assert.throws(() => checkAutomaticRelayTargets(relay, answers), { code: 'DM_RELAY_NON_PUBLIC' });
});
