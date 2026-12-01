import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import https from 'node:https';
import test from 'node:test';
import tls from 'node:tls';

import fetcher from '../electron/friends-link-preview-fetch.cjs';

const {
  createFriendsLinkPreviewFetcher, selectFriendsLinkPreviewURL, openVerifiedPreviewSocket, fetchCheckedHTML, readTitle,
} = fetcher;
const article = 'https://news.pawtalk.net/article?q=trail#local-anchor';
const publicAnswer = { address: '8.8.8.8', family: 4 };

test('only explicit sender selection hands a normalized URL to the checked transport', async () => {
  const calls = [];
  const preview = createFriendsLinkPreviewFetcher({
    async resolve(name, options) { calls.push(['dns', name, options]); return [publicAnswer]; },
    async dial(target, checked) {
      calls.push(['dial', target.origin, checked.addresses]);
      return { destroy() { calls.push(['close']); } };
    },
    async read(url) { calls.push(['request', url.href]); return '<head><title> Sender &amp; preview </title></head>'; },
  });
  await assert.rejects(preview(article), /Explicit sender/);
  assert.deepEqual(calls, []);
  const selected = selectFriendsLinkPreviewURL('https://NEWS.pawtalk.net:443/a/../article?q=trail#local-anchor');
  assert.equal(selected.url.href, 'https://news.pawtalk.net/article?q=trail');
  assert.deepEqual(await preview(article, { explicit: true }),
    { href: 'https://news.pawtalk.net/article?q=trail', title: 'Sender & preview' });
  assert.deepEqual(calls, [
    ['dns', 'news.pawtalk.net.', { all: true }],
    ['dial', 'https://news.pawtalk.net', [publicAnswer]],
    ['request', 'https://news.pawtalk.net/article?q=trail'],
    ['close'],
  ]);
});

test('unsupported URLs fail before DNS and mixed nonpublic answers fail before a dial', async () => {
  let resolutions = 0;
  let dials = 0;
  const preview = createFriendsLinkPreviewFetcher({
    async resolve() {
      resolutions++;
      return [publicAnswer, { address: '127.0.0.1', family: 4 }];
    },
    async dial() { dials++; assert.fail('denied lookup reached the dialer'); },
  });
  for (const candidate of [
    'http://news.pawtalk.net/article', 'https://localhost/article', 'https://news.pawtalk.net:8443/article',
    'https://user@news.pawtalk.net/article', 'https://[::1]/article', 'https://news.pawtalk.net/article\\note',
    'https://news.pawtalk.net/line break', 'https://news.pawtalk.net/' + 'a'.repeat(2048),
  ]) await assert.rejects(preview(candidate, { explicit: true }));
  assert.equal(resolutions, 0);
  await assert.rejects(preview(article, { explicit: true }), { code: 'DM_RELAY_NON_PUBLIC' });
  assert.equal(resolutions, 1);
  assert.equal(dials, 0);
});

test('a canceled preview cannot reach a late DNS lookup, dial, HTTP request or title projection', async () => {
  for (const phase of ['before', 'lookup', 'dial', 'read']) {
    const controller = new AbortController();
    const reason = new Error('draft scope changed');
    const visited = [];
    const preview = createFriendsLinkPreviewFetcher({
      async resolve() {
        visited.push('lookup');
        if (phase === 'lookup') controller.abort(reason);
        return [publicAnswer];
      },
      async dial() {
        visited.push('dial');
        if (phase === 'dial') controller.abort(reason);
        return { destroy() { visited.push('close'); } };
      },
      async read() {
        visited.push('read');
        controller.abort(reason);
        return '<head><title>not exposed</title></head>';
      },
    });
    if (phase === 'before') controller.abort(reason);
    await assert.rejects(preview(article, { explicit: true, signal: controller.signal }), reason);
    assert.deepEqual(visited, {
      before: [], lookup: ['lookup'], dial: ['lookup', 'dial', 'close'], read: ['lookup', 'dial', 'read', 'close'],
    }[phase]);
  }
});

test('cancellation releases preview slots but cannot multiply outstanding OS DNS work', async () => {
  const finish = [];
  const preview = createFriendsLinkPreviewFetcher({
    resolve: () => new Promise(resolve => finish.push(resolve)),
    async dial() { assert.fail('canceled DNS work reached the dialer'); },
  });
  const controllers = Array.from({ length: 4 }, () => new AbortController());
  const pending = controllers.map(controller => {
    const rejected = assert.rejects(preview(article, { explicit: true, signal: controller.signal }), { name: 'AbortError' });
    return rejected;
  });
  try {
    await Promise.resolve();
    assert.equal(finish.length, 4);
    await assert.rejects(preview(article, { explicit: true }), /fetcher is busy/);
  } finally {
    for (const controller of controllers) controller.abort();
    await Promise.all(pending);
    try {
      await assert.rejects(preview(article, { explicit: true }), /resolver is busy/);
      assert.equal(finish.length, 4);
    } finally {
      for (const done of finish) done([publicAnswer]);
    }
  }
});

test('literal title parsing ignores inactive content and bounds Unicode and HTML', () => {
  assert.equal(readTitle('<head><!--hidden <title>wrong</title>--><script>let a="<title>bad</title>"</script><title> One &amp; two </title></head>'),
    'One & two');
  assert.equal(readTitle('<HEAD><TITLE>İ &lt;plain&gt;\u202e</TITLE  ><meta name="image" content="/hosted-image"></HEAD>'),
    'İ <plain>');
  assert.equal(readTitle('<script>"<head><title>fake</title></head>"</script><head><title>real</title></head>'), 'real');
  assert.equal(readTitle('<xmp><head><title>fake</title></head></xmp>'), null);
  assert.equal(readTitle('<head><title>First\r\nline</title></head>'), 'First line');
  assert.equal(readTitle('<body><title>invisible marker</title></body>'), null);
  assert.equal(readTitle('<head><title>' + 'x'.repeat(257) + '</title></head>'), null);
  assert.equal(readTitle('<head><title>' + '文'.repeat(86) + '</title></head>'), null);
  assert.equal(readTitle('<head><template><title>nested</title></template></head>'), null);
  assert.equal(readTitle('<head><title><b>markup</b></title></head>'), null);
  assert.equal(readTitle(' '.repeat(32768) + '<head><title>too late</title></head>'), null);
});

test('a closed TLS socket stops immediately instead of waiting for the preview deadline', async () => {
  const numeric = { address: '127.0.0.1', family: 4 };
  const expected = { hostname: 'preview-fixture.test', family: 0, port: 443 };
  const socket = new EventEmitter();
  let destroyed = 0;
  socket.destroy = () => destroyed++;
  const pending = openVerifiedPreviewSocket(expected, { addresses: [numeric] }, AbortSignal.timeout(2000), () => socket);
  socket.emit('close');
  await assert.rejects(pending, /closed before TLS/);
  assert.equal(destroyed, 1);
});

// Generate a transient local certificate using the same reduced DER encoding
// as the Relay TLS test fixture. It never writes a key or uses external tools.
function fixtureCertificate(host) {
  function der(tag, ...parts) {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  }
  const seq = (...parts) => der(0x30, ...parts);
  const subject = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from(host)))));
  const algorithm = seq(der(6, Buffer.from('2a8648ce3d040302', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), algorithm, subject, validity, subject,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, algorithm, der(3, Buffer.of(0), sign('sha256', tbs, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/g).join('\n');
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: '-----BEGIN CERTIFICATE-----\n' + lines + '\n-----END CERTIFICATE-----\n' };
}

test('one-shot preview verifies real TLS and refuses redirect, compression and oversized responses', async () => {
  const name = 'preview-fixture.test';
  const { key, cert } = fixtureCertificate(name);
  const visits = [];
  const server = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (request, response) => {
    const { host, cookie, authorization, referer, ['accept-encoding']: encoding } = request.headers;
    visits.push([request.url, request.method, host, cookie, authorization, referer, encoding]);
    switch (request.url) {
      case '/redirect': response.writeHead(302, { Location: 'https://other.invalid/' }); response.end(); break;
      case '/compressed': response.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'gzip' }); response.end(); break;
      case '/duplicate': response.writeHead(200, { 'Content-Type': ['text/html', 'text/html'] }); response.end(); break;
      case '/oversized':
        response.writeHead(200, { 'Content-Type': 'text/html' });
        response.write('x'.repeat(20 * 1024));
        response.end('x'.repeat(20 * 1024));
        break;
      case '/encoded':
        response.writeHead(200, { 'Content-Type': 'text/html' });
        response.end(Buffer.of(0xff, 0xfe, 0xff));
        break;
      default:
        response.writeHead(200, { 'Content-Type': 'text/html; charset="utf-8"' });
        response.end('<head><title> TLS fixture </title></head>');
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const { port } = server.address();
    const checked = { addresses: [{ address: '127.0.0.1', family: 4 }] };
    const target = { hostname: name, family: 0, port };
    const connect = options => tls.connect({ ...options, ca: cert });
    async function read(route) {
      const signal = AbortSignal.timeout(2000);
      // The public admission gate is exercised by mocked DNS above. This
      // lower-level TLS transport fixture owns the isolated loopback socket.
      const socket = await openVerifiedPreviewSocket(target, checked, signal, connect);
      return fetchCheckedHTML(new URL('https://' + name + ':' + port + route), socket, signal);
    }
    await assert.rejects(openVerifiedPreviewSocket(target, checked, AbortSignal.timeout(2000)));
    await assert.rejects(openVerifiedPreviewSocket({ ...target, hostname: 'wrong.test' },
      checked, AbortSignal.timeout(2000), connect), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
    assert.deepEqual(visits, []);
    assert.equal(readTitle(await read('/page')), 'TLS fixture');
    await assert.rejects(read('/redirect'), /direct UTF-8 HTML/);
    await assert.rejects(read('/compressed'), /direct UTF-8 HTML/);
    await assert.rejects(read('/duplicate'), /direct UTF-8 HTML/);
    await assert.rejects(read('/oversized'), /too large/);
    await assert.rejects(read('/encoded'), { code: 'ERR_ENCODING_INVALID_ENCODED_DATA' });
    assert.deepEqual(visits, ['/page', '/redirect', '/compressed', '/duplicate', '/oversized', '/encoded'].map(route =>
      [route, 'GET', name + ':' + port, undefined, undefined, undefined, 'identity']));
  } finally { await new Promise(resolve => server.close(resolve)); }
});
