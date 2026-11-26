const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

const rootCredential = 'pawtalk:friends:root:v1';

function friendsProfileIdForRoot(profileKey) {
  if (typeof profileKey !== 'string' || profileKey.length !== 43) return null;
  const bytes = Buffer.from(profileKey, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== profileKey) return null;
  return createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', profileKey)).digest('hex');
}

function verifyFriendsRootSignature(profileKey, bytes, signature) {
  if (friendsProfileIdForRoot(profileKey) === null || !Buffer.isBuffer(signature) || signature.length !== 64) return false;
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: profileKey } });
    return verify(null, bytes, key, signature);
  } catch {
    return false;
  }
}

function rootPublicIdentity(encoded) {
  const invalid = () => Object.assign(new Error('Invalid stored Friends root'), { code: 'FRIENDS_ROOT_INVALID' });
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(encoded)) throw invalid();

  const der = Buffer.from(encoded, 'base64url');
  try {
    if (der.toString('base64url') !== encoded) throw invalid();
    const key = createPrivateKey({ format: 'der', type: 'pkcs8', key: der });
    if (key.asymmetricKeyType !== 'ed25519') throw invalid();
    const profileKey = createPublicKey(key).export({ format: 'jwk' }).x;
    const profileId = friendsProfileIdForRoot(profileKey);
    return Object.freeze({ profileId, profileKey });
  } catch {
    throw invalid();
  } finally {
    der.fill(0);
  }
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
    return saved === null ? null : rootPublicIdentity(saved);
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

  async #loadOrCreate() {
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved !== null) return rootPublicIdentity(saved);

    const { privateKey } = generateKeyPairSync('ed25519');
    const der = privateKey.export({ format: 'der', type: 'pkcs8' });
    try {
      const encoded = der.toString('base64url');
      const identity = rootPublicIdentity(encoded);
      await this.#credentials.save(rootCredential, encoded);
      return identity;
    } finally {
      der.fill(0);
    }
  }
}

module.exports = { FriendsIdentity, friendsProfileIdForRoot, verifyFriendsRootSignature };
