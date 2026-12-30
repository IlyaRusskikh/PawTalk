'use strict';

const { createHash } = require('node:crypto');

const namespace = 'friends-decision-pages-v1';
const domain = 'pawtalk-friends-decision-pages-v1';
const pageBytes = 1200;
const fragmentBytes = 512;
const maxPages = 16;
const fields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const canonical = bytes => {
  try { return Buffer.isBuffer(bytes) && bytes.equals(Buffer.from(JSON.stringify(JSON.parse(bytes.toString('utf8'))))); }
  catch { return false; }
};
function validScope(scope) {
  return exact(scope, fields) && fields.every(field => hex(scope[field])) &&
    scope.localProfileId !== scope.peerProfileId;
}
function key(scope, digest) {
  return createHash('sha256').update(domain).update('\0')
    .update(JSON.stringify(fields.map(field => scope[field]))).update('\0').update(digest).digest('hex');
}
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

// One signed checkpoint or transfer delta per bounded set. A full historical
// chain may require multiple independently authorized sets; the Relay never
// receives a decrypted page or its semantic type.
function encodeDecisionControlPages({ scope, record }) {
  if (!validScope(scope) || !canonical(record) || record.length < 1 ||
      record.length > fragmentBytes * maxPages) throw new Error('Invalid decision control record');
  const recordDigest = digest(record);
  const total = Math.ceil(record.length / fragmentBytes);
  const pages = [];
  for (let index = 0; index < total; index++) {
    const body = { version: 1, scope, recordDigest, index, total,
      fragment: record.subarray(index * fragmentBytes, (index + 1) * fragmentBytes).toString('base64url') };
    const bytes = Buffer.from(JSON.stringify(body));
    if (bytes.length > pageBytes) throw new Error('Decision control page too large');
    const page = Buffer.alloc(pageBytes, 0x20);
    bytes.copy(page);
    pages.push(page);
  }
  return Object.freeze({ recordDigest, pages: Object.freeze(pages) });
}

function decodeDecisionControlPage(plaintext, scope) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length !== pageBytes || !validScope(scope)) return null;
  try {
    const parsed = JSON.parse(plaintext.toString('utf8').trimEnd());
    if (!exact(parsed, ['version', 'scope', 'recordDigest', 'index', 'total', 'fragment']) ||
        parsed.version !== 1 || !exact(parsed.scope, fields) ||
        fields.some(field => parsed.scope[field] !== scope[field]) || !hex(parsed.recordDigest) ||
        !Number.isSafeInteger(parsed.index) || !Number.isSafeInteger(parsed.total) ||
        parsed.total < 1 || parsed.total > maxPages || parsed.index < 0 || parsed.index >= parsed.total ||
        typeof parsed.fragment !== 'string') return null;
    const fragment = Buffer.from(parsed.fragment, 'base64url');
    const encoded = Buffer.from(JSON.stringify(parsed));
    if (fragment.length < 1 || fragment.length > fragmentBytes ||
        fragment.toString('base64url') !== parsed.fragment || encoded.length > pageBytes ||
        !plaintext.subarray(0, encoded.length).equals(encoded) ||
        plaintext.subarray(encoded.length).some(byte => byte !== 0x20)) return null;
    return Object.freeze({ recordDigest: parsed.recordDigest, index: parsed.index,
      total: parsed.total, fragment: Buffer.from(fragment) });
  } catch { return null; }
}

// Call inside the same protected transaction that advances the current Signal
// receive session. Only a complete, digest-matching object is returned to the
// separate signed-chain and independent checkpoint verifier.
async function commitDecisionControlPageFromTransaction(tx, { scope, plaintext }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.putState !== 'function' ||
      typeof tx?.insertState !== 'function') throw new Error('Invalid protected control writer');
  const page = decodeDecisionControlPage(plaintext, scope);
  if (!page) throw new Error('Invalid decision control page');
  const recordKey = key(scope, page.recordDigest);
  const indexKey = key(scope, '0'.repeat(64));
  const indexRaw = await tx.getState(namespace, indexKey);
  let index;
  try {
    index = indexRaw === null ? [] : JSON.parse(indexRaw.toString('utf8'));
    if (!Array.isArray(index) || index.length > 16 || index.some(item => !hex(item)) ||
        new Set(index).size !== index.length ||
        indexRaw !== null && !indexRaw.equals(Buffer.from(JSON.stringify(index)))) {
      throw new Error('Invalid protected decision control index');
    }
    if (!index.includes(page.recordDigest)) {
      if (index.length === 16) throw new Error('Decision control assembly capacity exceeded');
      index = [...index, page.recordDigest];
      await tx.putState(namespace, indexKey, Buffer.from(JSON.stringify(index)));
    }
  } finally { indexRaw?.fill(0); }
  const raw = await tx.getState(namespace, recordKey);
  let state;
  try {
    state = raw === null ? { version: 1, scope, recordDigest: page.recordDigest,
      total: page.total, fragments: Array(page.total).fill(null) } : JSON.parse(raw.toString('utf8'));
    if (!exact(state, ['version', 'scope', 'recordDigest', 'total', 'fragments']) ||
        state.version !== 1 || !exact(state.scope, fields) ||
        fields.some(field => state.scope[field] !== scope[field]) ||
        state.recordDigest !== page.recordDigest || state.total !== page.total ||
        !Array.isArray(state.fragments) || state.fragments.length !== page.total ||
        state.fragments.some(item => item !== null && (typeof item !== 'string' ||
          Buffer.from(item, 'base64url').toString('base64url') !== item)) ||
        raw !== null && !raw.equals(Buffer.from(JSON.stringify(state)))) {
      throw new Error('Invalid protected decision control assembly');
    }
    const fragment = page.fragment.toString('base64url');
    if (state.fragments[page.index] !== null && state.fragments[page.index] !== fragment) {
      throw new Error('Conflicting decision control page');
    }
    if (state.fragments[page.index] === null) {
      state.fragments[page.index] = fragment;
      await tx[raw === null ? 'insertState' : 'putState'](namespace, recordKey,
        Buffer.from(JSON.stringify(state)));
    }
    if (state.fragments.includes(null)) return { status: 'pending', received: state.fragments.filter(Boolean).length };
    const record = Buffer.concat(state.fragments.map(value => Buffer.from(value, 'base64url')));
    if (record.length > fragmentBytes * maxPages || digest(record) !== page.recordDigest || !canonical(record)) {
      record.fill(0);
      throw new Error('Invalid completed decision control record');
    }
    return { status: 'complete', record };
  } finally { raw?.fill(0); page.fragment.fill(0); }
}

module.exports = { encodeDecisionControlPages, decodeDecisionControlPage,
  commitDecisionControlPageFromTransaction, pageBytes, maxPages };
