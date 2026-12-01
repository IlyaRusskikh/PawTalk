'use strict';

const dns = require('node:dns/promises');
const https = require('node:https');
const { isIP } = require('node:net');
const tls = require('node:tls');
const { checkAutomaticRelayTargets, parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');

const maxBodyBytes = 32 * 1024;
const maxHeaderBytes = 8 * 1024;
const maxTitleBytes = 256;
const maxURLBytes = 2048;
const maxActivePreviews = 4;
const maxPendingLookups = 4;
const timeoutMs = 4500;
const rawElements = new Set(['script', 'style', 'textarea', 'iframe', 'xmp', 'noembed', 'noframes', 'title']);
const entities = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
let activePreviews = 0;
let pendingLookups = 0;

function selectFriendsLinkPreviewURL(value) {
  if (typeof value !== 'string' || value.length > maxURLBytes || /[^\x21-\x7e]|\\/.test(value)) {
    throw new Error('Unsupported preview URL');
  }
  const authority = /^https:\/\/([^/?#]+)(?=[/?#]|$)/i.exec(value)?.[1];
  if (!authority) throw new Error('HTTPS preview URL required');
  const target = parseAutomaticRelayOrigin('https://' + authority);
  if (target.port !== 443) throw new Error('Preview requires the standard HTTPS port');
  const url = new URL(value);
  if (url.origin !== target.origin || url.username || url.password) throw new Error('Unexpected preview origin');
  url.hash = '';
  if (url.href.length > maxURLBytes) throw new Error('Unsupported preview URL');
  return { target, url };
}

function resolveChecked(target, signal, resolve) {
  signal.throwIfAborted();
  if (target.family) return Promise.resolve(checkAutomaticRelayTargets(target.origin));
  if (pendingLookups >= maxPendingLookups) throw new Error('Preview resolver is busy');
  pendingLookups++;
  return new Promise((accept, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    Promise.resolve().then(() => {
      signal.throwIfAborted();
      // Use the absolute name. Resolver search suffixes must not change the target.
      return resolve(target.hostname + '.', { all: true });
    }).then(answers => {
      signal.throwIfAborted();
      return checkAutomaticRelayTargets(target.origin, answers);
    }).then(accept, reject).finally(() => {
      // Canceling the wait does not stop OS DNS work; retain its slot until it settles.
      pendingLookups--;
      signal.removeEventListener('abort', abort);
    });
  });
}

function waitForTLS(socket, signal) {
  return new Promise((resolve, reject) => {
    function finish(error) {
      socket.removeListener('secureConnect', connected);
      socket.removeListener('error', failed);
      socket.removeListener('close', closed);
      signal.removeEventListener('abort', aborted);
      if (error) reject(error);
      else resolve();
    }
    const connected = () => finish();
    const failed = error => finish(error);
    const closed = () => finish(new Error('Preview socket closed before TLS verification'));
    const aborted = () => finish(signal.reason);
    socket.once('secureConnect', connected);
    socket.once('error', failed);
    socket.once('close', closed);
    signal.addEventListener('abort', aborted, { once: true });
    if (signal.aborted) aborted();
  });
}

async function openVerifiedPreviewSocket(target, checked, signal, connect = tls.connect) {
  signal.throwIfAborted();
  const numeric = checked.addresses[0];
  const socket = connect({
    host: numeric.address, family: numeric.family, port: target.port,
    ...(target.family ? {} : { servername: target.hostname }),
    rejectUnauthorized: true, minVersion: 'TLSv1.2', ALPNProtocols: ['http/1.1'],
    checkServerIdentity: (_server, certificate) => tls.checkServerIdentity(target.hostname, certificate),
  });
  let verified = false;
  try {
    await waitForTLS(socket, signal);
    signal.throwIfAborted();
    const address = socket.remoteAddress;
    const remote = isIP(address) === 6 ? new URL('https://[' + address + ']').hostname.slice(1, -1) : address;
    if (!socket.authorized || socket.remotePort !== target.port || remote !== numeric.address ||
        (socket.alpnProtocol && socket.alpnProtocol !== 'http/1.1')) {
      throw new Error('Preview socket failed verification');
    }
    verified = true;
    return socket;
  } finally { if (!verified) socket.destroy(); }
}

function endOfTag(html, start) {
  let quote;
  for (let index = start; index < html.length; index++) {
    const value = html[index];
    if (quote) {
      if (value === quote) quote = undefined;
    } else if (value === '"' || value === "'") quote = value;
    else if (value === '>') return index + 1;
    else if (value === '<') return -1;
  }
  return -1;
}

function readTitle(html) {
  if (typeof html !== 'string' || html.length > maxBodyBytes || Buffer.byteLength(html) > maxBodyBytes) return null;
  // Match closing tags against the original text so Unicode case expansion
  // cannot shift an offset between title start and end.
  const next = /<(?:(!--)|(\/?[a-z][a-z0-9:-]*)(?=[\s/>]))/gi;
  let inHead = false;
  let token;
  while ((token = next.exec(html)) !== null) {
    const name = (token[1] ?? token[2]).toLowerCase();
    if (name === '!--') {
      const close = html.indexOf('-->', next.lastIndex);
      if (close < 0) return null;
      next.lastIndex = close + 3;
      continue;
    }
    const end = endOfTag(html, next.lastIndex);
    if (end < 0) return null;
    next.lastIndex = end;
    if (name === '/head' || name === 'body' || name === 'template' || name === 'noscript' ||
        name === 'svg' || name === 'math' || name === 'plaintext') return null;
    if (name === 'head') {
      if (inHead) return null;
      inHead = true;
    }
    if (rawElements.has(name)) {
      const closing = new RegExp('</' + name + '\\s*>', 'gi');
      closing.lastIndex = end;
      const close = closing.exec(html);
      if (!close) return null;
      next.lastIndex = closing.lastIndex;
      if (name !== 'title' || !inHead) continue;
      const text = html.slice(end, close.index);
      if (/[<>]/.test(text)) return null;
      const title = text.replace(/&(amp|lt|gt|quot|apos);/g, (_entity, kind) => entities[kind])
        .replace(/[\t\n\f\r]/g, ' ').replace(/[\p{C}]/gu, '').replace(/\s+/gu, ' ').trim();
      return title && Buffer.byteLength(title) <= maxTitleBytes ? title : null;
    }
  }
  return null;
}

function fetchCheckedHTML(url, socket, signal) {
  const agent = new https.Agent({ keepAlive: false, maxSockets: 1 });
  let handedOff = false;
  // Use only the already verified socket. This agent cannot open a second
  // connection or inherit the default agent's proxy or credential settings.
  agent.createConnection = (_options, done) => {
    if (handedOff) done(new Error('Preview socket already used'));
    else { handedOff = true; done(null, socket); }
  };
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const request = https.request(url, {
      method: 'GET', agent, signal, maxHeaderSize: maxHeaderBytes,
      headers: { Accept: 'text/html', 'Accept-Encoding': 'identity', Connection: 'close' },
    }, async response => {
      try {
        const [type, extraType] = response.headersDistinct['content-type'] ?? [];
        const [encoding, extraEncoding] = response.headersDistinct['content-encoding'] ?? [];
        if (response.statusCode !== 200 || extraType !== undefined || extraEncoding !== undefined ||
            !/^text\/html(?:\s*;\s*charset\s*=\s*(?:utf-?8|"utf-?8"))?$/i.test(type ?? '') ||
            (encoding !== undefined && encoding.toLowerCase() !== 'identity')) {
          throw new Error('Preview expects direct UTF-8 HTML');
        }
        const reportedSize = response.headers['content-length'];
        if (reportedSize !== undefined && Number(reportedSize) > maxBodyBytes) throw new Error('Preview response too large');
        let length = 0;
        const chunks = [];
        for await (const chunk of response) {
          signal.throwIfAborted();
          length += chunk.length;
          if (length > maxBodyBytes) throw new Error('Preview response too large');
          chunks.push(chunk);
        }
        signal.throwIfAborted();
        resolve(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length)));
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    request.once('error', reject);
    request.end();
  }).finally(() => { agent.destroy(); socket.destroy(); });
}

function createFriendsLinkPreviewFetcher({
  resolve = dns.lookup.bind(dns), dial = openVerifiedPreviewSocket, read = fetchCheckedHTML,
} = {}) {
  return async (value, { signal: supplied, explicit } = {}) => {
    if (explicit !== true) throw new Error('Explicit sender preview selection required');
    const { target, url } = selectFriendsLinkPreviewURL(value);
    const timeout = AbortSignal.timeout(timeoutMs);
    const signal = supplied ? AbortSignal.any([supplied, timeout]) : timeout;
    signal.throwIfAborted();
    if (activePreviews >= maxActivePreviews) throw new Error('Preview fetcher is busy');
    activePreviews++;
    try {
      const checked = await resolveChecked(target, signal, resolve);
      signal.throwIfAborted();
      const socket = await dial(target, checked, signal);
      try {
        signal.throwIfAborted();
        const page = await read(url, socket, signal);
        signal.throwIfAborted();
        const title = readTitle(page);
        return title === null ? null : Object.freeze({ href: url.href, title });
      } finally { socket.destroy(); }
    } finally { activePreviews--; }
  };
}

module.exports = {
  createFriendsLinkPreviewFetcher, selectFriendsLinkPreviewURL, openVerifiedPreviewSocket, fetchCheckedHTML, readTitle,
};
