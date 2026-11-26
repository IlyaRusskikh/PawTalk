const { createPrivateKey, createPublicKey, generateKeyPairSync, sign } = require('node:crypto');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { preparePrivateContactCard, readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');

const { preparePrivateFriendRequest, preparePrivateFriendResolution } = require('./friends-request-proof.cjs');

const rootCredential = 'pawtalk:friends:root:v1';

function storedRootKey(encoded) {
  const invalid = () => Object.assign(new Error('Invalid stored Friends root'), { code: 'FRIENDS_ROOT_INVALID' });
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(encoded)) throw invalid();

  const der = Buffer.from(encoded, 'base64url');
  try {
    if (der.toString('base64url') !== encoded) throw invalid();
    const key = createPrivateKey({ format: 'der', type: 'pkcs8', key: der });
    if (key.asymmetricKeyType !== 'ed25519') throw invalid();
    return key;
  } catch {
    throw invalid();
  } finally {
    der.fill(0);
  }
}

function rootPublicIdentity(key) {
  const profileKey = createPublicKey(key).export({ format: 'jwk' }).x;
  const profileId = friendsProfileIdForRoot(profileKey);
  return Object.freeze({ profileId, profileKey });
}

// Instantiate once per Client main process. Only explicit onboarding calls
// create a root; reads never import or infer trust from Community credentials.
class FriendsIdentity {
  #credentials;
  #creating;

  constructor(credentials) {
    this.#credentials = credentials;
  }

  async get() {
    if (this.#creating) return this.#creating;
    const saved = await this.#credentials.load(rootCredential, { required: true });
    return saved === null ? null : rootPublicIdentity(storedRootKey(saved));
  }

  async create() {
    if (this.#creating) return this.#creating;
    this.#creating = this.#loadOrCreate();
    try {
      return await this.#creating;
    } finally {
      this.#creating = undefined;
    }
  }

  // This is a trusted main-process method. Only a prepared card transcript may
  // be signed here, and loading a missing root never creates one.
  async issuePrivateContactCard({
    expectedProfileId, selectedRoutes, purpose, expiresAtMs, maxLifetimeMs, clock, readRouteDisclosure,
  }) {
    const routes = readPrivateContactCardRoutes(selectedRoutes);
    if (routes === null) return { status: 'invalid-card-routes' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    const { privateKey, profileId, profileKey } = root;
    const result = preparePrivateContactCard({
      profileId, profileRoot: profileKey, purpose, routes, expiresAtMs, maxLifetimeMs, clock, readRouteDisclosure,
    });
    if (result.status !== 'prepared-card') return result;
    const signature = sign(null, result.frame, privateKey).toString('base64url');
    return { status: 'issued-card', card: Object.freeze({ ...result.card, signature }) };
  }

  async issuePrivateFriendRequest({ expectedProfileId, recipientProfileId, requestId, issuedAtMs, expiresAtMs }) {
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    const prepared = preparePrivateFriendRequest({
      requestId, senderProfileId: root.profileId, senderRoot: root.profileKey, recipientProfileId, issuedAtMs, expiresAtMs,
    });
    if (!prepared) return { status: 'invalid-request' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    return { status: 'issued-request', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  async issuePrivateFriendResolution({ expectedProfileId, request, kind, issuedAtMs }) {
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    const prepared = preparePrivateFriendResolution({
      request, kind, actorProfileId: root.profileId, actorRoot: root.profileKey, issuedAtMs,
    });
    if (!prepared) return { status: 'invalid-resolution' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    return { status: 'issued-resolution', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  async #loadBoundRoot(expectedProfileId) {
    if (this.#creating) await this.#creating;
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved === null) return { status: 'identity-required' };
    const privateKey = storedRootKey(saved);
    const { profileId, profileKey } = rootPublicIdentity(privateKey);
    if (profileId !== expectedProfileId) return { status: 'identity-mismatch' };
    return { privateKey, profileId, profileKey };
  }

  async #loadOrCreate() {
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved !== null) return rootPublicIdentity(storedRootKey(saved));

    const { privateKey } = generateKeyPairSync('ed25519');
    const der = privateKey.export({ format: 'der', type: 'pkcs8' });
    try {
      const encoded = der.toString('base64url');
      const identity = rootPublicIdentity(privateKey);
      await this.#credentials.save(rootCredential, encoded);
      return identity;
    } finally {
      der.fill(0);
    }
  }
}

module.exports = { FriendsIdentity };
