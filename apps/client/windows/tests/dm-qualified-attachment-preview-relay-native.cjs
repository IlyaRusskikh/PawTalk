'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, createPrivateKey, createPublicKey, randomBytes } = require('node:crypto');
const { createInterface } = require('node:readline');
const { setTimeout: delay } = require('node:timers/promises');
const { readFileSync } = require('node:fs');
const fs = require('node:fs/promises');
const https = require('node:https');
const path = require('node:path');
const { app, BrowserWindow, ipcMain, nativeImage } = require('electron');
const { initializeParty } = require('./dm-own-device-sync-native.cjs');
const { exchangeFixturePreKeys } = require('./dm-friends-fanout-relay-native.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { persistFriendsSealedFile } = require('../electron/friends-sealed-file-store.cjs');
const { outgoingFriendsMediaDescriptor } = require('../electron/friends-media-descriptor.cjs');
const { dmFileManifestDigest, dmFileCaptionDigest } = require('../electron/dm-file-envelope.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { stageAcceptedConsentFromTransaction, listPendingAcceptedConsentsFromTransaction } = require('../electron/friends-accepted-consent.cjs');
const { saveFirstContactReturnFromTransaction, readFirstContactReturnFromTransaction } = require('../electron/friends-first-contact-return.cjs');
const { verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
const { saveFriendsRelationshipRequestFromTransaction,
  saveFriendsRelationshipAcceptanceFromTransaction } = require('../electron/friends-relationship-proof.cjs');
const { createFriendsHistoryService, registerFriendsHistoryIPC } = require('../electron/friends-history-service.cjs');
const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
const { readStagedOutgoingDMFileFromTransaction } = require('../electron/dm-outgoing-file.cjs');
const { createDMIncomingFileReceiver, readStoredDMIncomingFile, readStoredDMIncomingFilePresentation,
  readPendingDMIncomingFileTransfer } = require('../electron/dm-incoming-file.cjs');
const { acceptDiscoveredDMEnvelope } = require('../electron/dm-message-delivery.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { deliverRelayDMFile } = require('../electron/dm-relay-file-delivery.cjs');
const { processRelayInboxPage } = require('../electron/dm-relay-delivery.cjs');
const { createNativeFriendsDirectFiles } = require('../electron/friends-native-direct-files.cjs');
const { readLocalFriendsFilePreviewAdvertisement, publishFriendsFilePreview } = require('../electron/friends-file-preview-publication.cjs');
const { encodeFriendsOutgoingFilePreview } = require('../electron/friends-file-preview-media.cjs');
const { persistReceivedFriendsFile, previewReceivedFriendsFile } = require('../electron/friends-received-file-store.cjs');
const { signFriendsFileGalleryCapability, verifyFriendsFileGalleryCapability,
  verifyFriendsFilePreviewCapability } = require('../electron/friends-read-receipt-capability.cjs');

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const id = () => randomBytes(32).toString('hex');
const clock = () => Date.now();
const signal = AbortSignal.timeout(105_000);
const active = () => !signal.aborted;
const guard = { signal, withSend(start) { signal.throwIfAborted(); start(); } };
const caption = 'Квалификационная галерея 🐾';
const previewQualification = Object.freeze({ BrowserWindow, nativeImage });
const qualifyStockWindows = process.env.PAWTALK_QUALIFY_PREVIEW_STOCK_WINDOWS === '1';

async function party(input, name, api, native) {
  const { expected, deviceKey } = input.primary[name];
  const proof = name === 'sender' ? input.senderRoster : input.recipientRoster;
  const privateKey = createPrivateKey({ key: Buffer.from(deviceKey, 'base64'), format: 'der', type: 'pkcs8' });
  const device = { privateKey, deviceId: expected.deviceId, deviceKey: createPublicKey(privateKey).export({ format: 'jwk' }).x };
  const profile = { profileId: expected.profileId, profileKey: proof.root };
  const result = await initializeParty({ name, native, api, device, profile, proof, clock });
  assert.equal(result.rosterHead, expected.rosterHead);
  if (qualifyStockWindows) {
    const root = Buffer.from(name === 'sender' ? input.senderRootKey : input.recipientRootKey, 'base64');
    try { await result.credentials.save('pawtalk:friends:root:v1', root.toString('base64url')); }
    finally { root.fill(0); }
    result.identity = new FriendsIdentity(result.credentials);
    assert.equal((await result.identity.get()).profileId, profile.profileId);
  }
  if (qualifyStockWindows && name !== 'legacy') result.stockHome = path.join(input.directory, 'stock-' + name);
  return { ...result, name, profile, privateKey, rosterProof: proof, async reopen() {
    await this.storage.close();
    this.storage = this.open('open');
  } };
}

async function signedFriendship(sender, recipient, requestId) {
  const issuedAtMs = clock() - 2_000;
  const acceptedAtMs = issuedAtMs + 1_000;
  const issued = await sender.identity.issuePrivateFriendRequest({ expectedProfileId: sender.local.profileId,
    recipientProfileId: recipient.local.profileId, requestId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 });
  assert.equal(issued.status, 'issued-request');
  const checked = await verifyPrivateFriendRequest({ proof: issued.proof,
    expectedSenderProfileId: sender.local.profileId, expectedRecipientProfileId: recipient.local.profileId,
    pinnedSenderRoot: sender.profile.profileKey, nowMs: acceptedAtMs });
  assert.equal(checked.status, 'verified');
  const accepted = await recipient.identity.issuePrivateFriendResolution({ expectedProfileId: recipient.local.profileId,
    request: checked.request, kind: 'accept', issuedAtMs: acceptedAtMs });
  assert.equal(accepted.status, 'issued-resolution');
  return { request: issued.proof, acceptance: accepted.proof, row: {
    requestId: checked.request.requestId, requestDigest: checked.request.requestDigest,
    senderProfileId: sender.local.profileId, recipientProfileId: recipient.local.profileId,
    issuedAtMs, expiresAtMs: checked.request.expiresAtMs, status: 'accepted',
  }, friendSinceMs: acceptedAtMs };
}

async function seedFriendship(sender, recipient, signed) {
  const { profileId: localProfileId } = sender.local;
  const { profileId: peerProfileId } = recipient.local;
  const now = signed.friendSinceMs;
  const pairs = new FriendsPairStore({ storage: sender.storage, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: now, friendSinceMs: now,
    requests: [signed.row] };
  await sender.storage.transaction(async tx => {
    assert.equal(await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, null,
      { peerRoot: recipient.profile.profileKey, peerTrust: 'tofu', pair }), true);
    const scope = { localProfileId, peerProfileId, pair, nowMs: clock() };
    assert.equal(await saveFriendsRelationshipRequestFromTransaction(tx, { ...scope, proof: signed.request }), true);
    assert.equal(await saveFriendsRelationshipAcceptanceFromTransaction(tx, { ...scope, proof: signed.acceptance }), true);
  });
}

async function seedSyntheticFriendship(sender, recipient) {
  const { profileId: localProfileId } = sender.local;
  const { profileId: peerProfileId } = recipient.local;
  const now = clock();
  const pairs = new FriendsPairStore({ storage: sender.storage, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: now, friendSinceMs: now,
    requests: [{ requestId: id(), requestDigest: id(), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: now - 1, expiresAtMs: now + 60_000, status: 'accepted' }] };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null,
    { peerRoot: recipient.profile.profileKey, peerTrust: 'tofu', pair }), true);
}

function nativeStorage(api, local, peer) {
  return local.storage.delivery(createDMSignalBinding({ api, local: local.local, peer: { ...peer.local,
    publicKey: api.PublicKey.deserialize(Buffer.from(peer.proof.signalPublicKey, 'base64url')) } }));
}

async function recordVideoFixture() {
  async function record() {
    const canvas = document.createElement('canvas');
    canvas.width = 320;
    canvas.height = 180;
    const context = canvas.getContext('2d');
    const stream = canvas.captureStream(20);
    const recorder = new MediaRecorder(stream, { mimeType: 'video/webm;codecs=vp8' });
    const chunks = [];
    recorder.addEventListener('dataavailable', event => chunks.push(event.data));
    const done = new Promise((resolve, reject) => {
      recorder.addEventListener('stop', () => resolve(new Blob(chunks)), { once: true });
      recorder.addEventListener('error', event => reject(event.error), { once: true });
    });
    let step = 0;
    const draw = () => {
      context.fillStyle = '#db9650';
      context.fillRect(0, 0, canvas.width, canvas.height);
      context.fillStyle = '#2259b3';
      context.fillRect(step++ * 4, 20, 72, 96);
    };
    draw();
    recorder.start();
    const ticker = setInterval(draw, 50);
    try {
      await new Promise(resolve => setTimeout(resolve, 600));
      recorder.stop();
      return new Uint8Array(await (await done).arrayBuffer()).toBase64();
    } finally {
      clearInterval(ticker);
      stream.getTracks().forEach(track => track.stop());
    }
  }
  const source = new BrowserWindow({ show: false, webPreferences: {
    sandbox: true, contextIsolation: true, nodeIntegration: false, backgroundThrottling: false,
  } });
  try {
    await source.loadURL('data:text/html,<title>Friends video fixture</title>');
    return Buffer.from(await source.webContents.executeJavaScript(`(${record})()`), 'base64');
  } finally { source.destroy(); }
}

async function sealMember(directory, sources, sender, recipient, originAuthorization, index,
  { width = 96, height = 64, noisy = false, sourceBytes, kind = 'image', mediaType = 'image/png' } = {}) {
  let original;
  if (sourceBytes) original = Buffer.from(sourceBytes);
  else {
    const bitmap = Buffer.alloc(width * height * 4, index === 0 ? 23 : 215);
    let seed = 0x5eed1234;
    if (noisy) for (let offset = 0; offset < bitmap.length; offset += 4) {
      for (let channel = 0; channel < 3; channel++) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        bitmap[offset + channel] = channel === 2 ? 128 : 124 + ((seed >>> 24) & 7);
      }
    }
    for (let offset = 3; offset < bitmap.length; offset += 4) bitmap[offset] = 255;
    const image = nativeImage.createFromBitmap(bitmap, { width, height });
    bitmap.fill(0);
    original = image.toPNG();
  }
  const sourcePath = path.join(sources, `original-${index}.${kind === 'video' ? 'webm' : 'png'}`);
  const file = { fileId: id(), messageId: id(), originProfileId: sender.local.profileId, originDeviceId: sender.local.deviceId,
    originAuthorization, peerProfileId: recipient.local.profileId, plaintextBytes: original.length,
    kind, mediaType, originalName: path.basename(sourcePath) };
  await fs.writeFile(sourcePath, original, { flag: 'wx' });
  const source = await fs.open(sourcePath, 'r');
  try {
    const manifest = await persistFriendsSealedFile({ directory, storage: sender.storage,
      ownerProfileId: sender.local.profileId, source, context: file, requireCurrent: active, signal });
    return { manifest, original };
  } finally {
    await source.close();
    await fs.unlink(sourcePath);
  }
}

async function assertNoOriginalInSealedMedia(directory, originals) {
  const entries = await fs.readdir(directory, { withFileTypes: true });
  assert.ok(entries.length > 0, 'Expected encrypted attachment files');
  for (const entry of entries) {
    assert.equal(entry.isFile(), true, 'Sealed media contains an unexpected non-file');
    const bytes = await fs.readFile(path.join(directory, entry.name));
    for (const original of originals) {
      assert.equal(bytes.includes(original), false, 'Sealed media contains an original PNG');
      // Include a compressed PNG segment so a truncated source is also caught.
      assert.equal(bytes.includes(original.subarray(8, Math.min(original.length, 72))), false,
        'Sealed media contains a plaintext PNG segment');
    }
  }
}

async function assertNoPlaintextInFixture(root, markers) {
  assert.ok(markers.length > 0 && markers.every(marker => Buffer.isBuffer(marker) && marker.length >= 64));
  async function containsMarker(file) {
    const bytes = await fs.readFile(file);
    try { return markers.some(marker => bytes.includes(marker)); }
    finally { bytes.fill(0); }
  }
  const control = path.join(root, 'plaintext-scan-positive-control');
  await fs.writeFile(control, markers[0], { flag: 'wx' });
  try {
    assert.equal(await containsMarker(control), true, 'The physical scan must detect a plaintext control');
  } finally { await fs.unlink(control); }
  let scanned = 0;
  const unreadable = [];
  const vanishedChromiumTemps = [];
  const isTransientElectronTemp = (directory, name) => path.basename(directory) === 'electron' &&
    /^(?:Local State)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/i.test(name);
  async function visit(directory) {
    for (const entry of await fs.readdir(directory, { withFileTypes: true })) {
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) { await visit(file); continue; }
      assert.equal(entry.isFile(), true, 'Fixture scan refuses a non-file or redirected path');
      let found;
      try { found = await containsMarker(file); }
      catch (error) {
        // Chromium writes short-lived UUID temp files in its own directory.
        // They can disappear between listing, reading and checking attributes
        // while this Electron fixture runs. Inspect persistent files normally.
        if (error.code === 'ENOENT' && isTransientElectronTemp(directory, entry.name) &&
            await fs.lstat(file).then(() => false, missing => missing.code === 'ENOENT')) {
          vanishedChromiumTemps.push(path.relative(root, file));
          continue;
        }
        if (error.code !== 'EBUSY') throw error;
        const held = await fs.lstat(file).catch(missing => {
          if (missing.code === 'ENOENT' && isTransientElectronTemp(directory, entry.name)) {
            vanishedChromiumTemps.push(path.relative(root, file));
            return null;
          }
          throw missing;
        });
        if (held === null) continue;
        assert.ok(entry.name === 'LOCK' && held.isFile() && held.size === 0,
          'A content-bearing fixture file is unreadable during physical inspection');
        unreadable.push(path.relative(root, file));
        continue;
      }
      assert.equal(found, false, `Disposable fixture retained plaintext in ${path.relative(root, file)}`);
      scanned++;
    }
  }
  await visit(root);
  assert.ok(scanned >= 3, 'Physical scan did not cover the expected fixture files');
  assert.ok(unreadable.length <= 3, 'Unexpected number of empty live browser locks');
  assert.ok(vanishedChromiumTemps.length <= 3, 'Unexpected number of vanished Chromium state writes');
  return { scanned, unreadable, vanishedChromiumTemps };
}

function rosterDevice(party) {
  return { ...party.rosterProof.record.devices.find(entry => entry.deviceId === party.local.deviceId),
    expiresAtMs: party.rosterProof.record.expiresAtMs, peerProfileId: party.local.profileId, rosterHead: party.rosterHead };
}

function mailboxOptions(relay, name, party) {
  const origin = `https://preview-${name}.pawtalk.net`;
  const { expected } = relay[party.name];
  return { origin, expected, signal, openTLS: fixtureTLS(relay, origin, expected.fingerprint, { pinOnly: true }),
    signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }), withHandshakeSend: guard.withSend };
}

async function confirmRouteOffers(relay, name, sender, recipients) {
  const senderBox = await openRelayMailbox(mailboxOptions(relay, name, sender));
  try {
    for (const consent of relay.consents) {
      const peer = recipients.find(item => item.local.deviceId === consent.deviceId);
      assert.ok(peer, 'Consent must address an exact recipient device');
      const peerBox = await openRelayMailbox(mailboxOptions(relay, name, peer));
      try {
        const request = { digest: consent.digest };
        assert.deepEqual(await senderBox.lookupDirectConsent(request, guard), { active: false });
        assert.deepEqual(await senderBox.confirmDirectConsent(request, guard), { committed: false });
        assert.deepEqual(await peerBox.lookupDirectConsent(request, guard), { active: false });
        assert.deepEqual(await peerBox.confirmDirectConsent(request, guard), { committed: true });
        assert.equal((await senderBox.lookupDirectConsent(request, guard)).active, true);
        assert.equal((await peerBox.lookupDirectConsent(request, guard)).active, true);
      } finally { peerBox.close(); }
    }
  } finally { senderBox.close(); }
}

async function stageStockConsent(relay, name, local, peer, signed) {
  const consent = relay.consents.find(item => item.deviceId === peer.local.deviceId);
  assert.ok(consent && consent.requestId === signed.row.requestId);
  const options = mailboxOptions(relay, name, local);
  const route = { origin: options.origin, relayId: options.expected.relayId,
    generationId: options.expected.generationId, tlsFingerprint: options.expected.fingerprint };
  const mailbox = await openRelayMailbox(options);
  let observed;
  try { observed = await mailbox.lookupDirectConsent({ digest: consent.digest }, guard); }
  finally { mailbox.close(); }
  assert.equal(observed.active, true);
  const { profileId: localProfileId, deviceId: localDeviceId } = local.local;
  const { profileId: peerProfileId, deviceId: peerDeviceId } = peer.local;
  const admissions = new FriendsRelayAdmissions({ storage: local.storage, profileId: localProfileId, clock });
  const saved = await admissions.save({ expectedRevision: 0, requireCurrent: active,
    result: { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
      fingerprint: route.tlsFingerprint, grantId: relay.grants[local.name], profileId: localProfileId,
      deviceId: localDeviceId, expiresAtMs: Math.min(observed.expiresAtMs, clock() + 60_000) } });
  assert.equal(saved.status, 'saved');
  const selection = new FriendsRelaySelections({ storage: local.storage, localProfileId, clock });
  assert.equal((await selection.select({ localDeviceId, peerProfileId, route, expectedRevision: 0,
    requireCurrent: active })).status, 'selected');
  const locator = { direction: local.name === 'sender' ? 'outgoing' : 'incoming',
    localProfileId, localDeviceId, peerProfileId, peerDeviceId, requestId: signed.row.requestId,
    requestDigest: signed.row.requestDigest, expiresAtMs: Math.min(observed.expiresAtMs, signed.row.expiresAtMs),
    peerRoot: peer.profile.profileKey, peerSignalPublicKey: peer.proof.signalPublicKey, route };
  const pair = (await new FriendsPairStore({ storage: local.storage, localProfileId })
    .readPair(localProfileId, peerProfileId)).pair;
  await local.storage.transaction(async tx => {
    assert.equal(await saveFirstContactReturnFromTransaction(tx, locator), true);
    const storedLocator = await readFirstContactReturnFromTransaction(tx, locator, clock());
    assert.ok(storedLocator);
    await stageAcceptedConsentFromTransaction(tx, { requireSelectedConsentRoute: true, locator: storedLocator,
      proof: signed.acceptance, pair, nowMs: clock(), expiresAtMs: storedLocator.expiresAtMs });
    const raw = await tx.getState('friends-accepted-consent', localProfileId);
    assert.ok(raw, 'Signed acceptance must stage a protected consent job');
    raw.fill(0);
    const jobs = await listPendingAcceptedConsentsFromTransaction(tx, { storage: local.storage,
      localProfileId, peerProfileId, nowMs: clock() });
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].requestDigest, signed.row.requestDigest);
  });
}

async function openRoute(api, relay, name, sender, recipients) {
  const senderOptions = mailboxOptions(relay, name, sender);
  const senderBox = await openRelayMailbox(senderOptions);
  const targets = [];
  try {
    await senderBox.publishSignalIdentity(sender.proof, guard);
    for (const peer of recipients) {
      const options = mailboxOptions(relay, name, peer);
      let mailbox = await openRelayMailbox(options);
      targets.push({ peer, options, mailbox });
      const consent = relay.consents.find(value => value.deviceId === peer.local.deviceId);
      const supplied = { digest: consent.digest, peerProfileId: peer.local.profileId, peerDeviceId: peer.local.deviceId, peerRosterHead: peer.rosterHead };
      assert.equal(senderBox.supportsDirectConsentTTL, true,
        'The qualified attachment route must advertise consent TTL v2');
      assert.equal(mailbox.supportsDirectConsentTTL, true);
      const activeRoute = await senderBox.lookupDirectConsentV2({ digest: consent.digest }, guard);
      assert.equal(activeRoute.active, true);
      const expiresAtMs = Math.min(activeRoute.expiresAtMs, clock() + 55_000);
      const { relayId, generationId } = options.expected;
      await mailbox.publishSignalIdentity(peer.proof, guard);
      const proof = signFriendsFileGalleryCapability({ profileId: peer.local.profileId, deviceId: peer.local.deviceId, rosterHead: peer.rosterHead,
        signalPublicKey: peer.proof.signalPublicKey, relayId, generationId, issuedAtMs: clock(), expiresAtMs, devicePrivateKey: peer.privateKey });
      await mailbox.publishFileGalleryCapability({ proof }, guard);
      const accepted = await senderBox.getFileGalleryCapability(supplied, guard);
      const support = verifyFriendsFileGalleryCapability({ proof: accepted, device: rosterDevice(peer), peerProfileId: peer.local.profileId,
        signalPublicKey: peer.proof.signalPublicKey, relayId, generationId, nowMs: clock() });
      assert.ok(support);
      assert.equal(senderBox.supportsFilePreviewCapability, true);
      assert.equal(mailbox.supportsFilePreviewCapability, true);
      const receiveRoute = await mailbox.lookupDirectConsentV2({ digest: consent.digest }, guard);
      assert.equal(receiveRoute.active, true);
      assert.equal(activeRoute.sendRevision, receiveRoute.receiveRevision);
      const lookup = { ...supplied, routeRevision: activeRoute.sendRevision };
      assert.equal(await senderBox.getFilePreviewCapability(lookup, guard), null);
      function lease(receiving) {
        const [local, remote] = receiving ? [peer, sender] : [sender, peer];
        const transferOptions = receiving ? options : senderOptions;
        const { expected } = transferOptions;
        const status = receiving ? receiveRoute : activeRoute;
        // The real direct-route lease carries a separate attachment deadline.
        // Keep this native fixture bound to the Relay's observed TTL as well;
        // a missing deadline must not make file authorization appear usable.
        const attachmentDeadlineMs = status.maxAttachmentTTLms > 1000
          ? Math.min(expiresAtMs, status.observedAtMs + status.maxAttachmentTTLms - 1000) : 0;
        const identity = () => ({ ...local.local, rosterProof: local.rosterProof, rosters: local.rosters, storage: local.storage, api, clock, signal });
        return { mailbox: receiving ? mailbox : senderBox, transferOptions, expiresAtMs, attachmentDeadlineMs,
          localRosterHead: local.rosterHead,
          localPreviewDevice: rosterDevice(local), issueSignalIdentityProof: () => local.devices.issueSignalIdentityProof(identity()),
          issueFilePreviewCapability: ({ previewBinding, requireRoute }) => local.devices.issueFilePreviewCapability(identity(), {
            relayId, generationId, rosterHead: local.rosterHead, authorityExpiresAtMs: expiresAtMs,
            requireCurrent: requireRoute, ...previewBinding,
          }),
          peerDevice: rosterDevice(remote), pin: remote.proof.signalPublicKey, verifyPair: active, requireCurrent: active,
          withCurrent: work => active() && work(), routeBinding: { digest: consent.digest, ...status }, context: {
            localProfileId: local.local.profileId, localDeviceId: local.local.deviceId, peerProfileId: remote.local.profileId,
            peerDeviceId: remote.local.deviceId, pairRevision: 1, route: { origin: transferOptions.origin, relayId: expected.relayId,
              generationId: expected.generationId, tlsFingerprint: expected.fingerprint },
          } };
      }
      let withdraw;
      if (peer.name === 'qualified') {
        const publish = supported => publishFriendsFilePreview({ api, lease: lease(true), storage: peer.storage, signal,
          requireCurrent: active, clock, supported });
        const before = lease(true);
        const wrongRevision = await before.issueFilePreviewCapability({ requireRoute: active,
          previewBinding: { consentDigest: consent.digest, routeRevision: receiveRoute.receiveRevision + 1, supported: true } });
        await assert.rejects(() => mailbox.publishFilePreviewCapability({ proof: wrongRevision }, guard), { code: 'DM_RELAY_MAILBOX_DENIED' });
        const previewProof = await publish(true);
        assert.ok(previewProof);
        const received = await senderBox.getFilePreviewCapability(lookup, guard);
        assert.deepEqual(received, previewProof);
        assert.ok(verifyFriendsFilePreviewCapability({ proof: received, device: rosterDevice(peer), peerProfileId: peer.local.profileId,
          signalPublicKey: peer.proof.signalPublicKey, relayId, generationId, nowMs: clock(), consentDigest: consent.digest,
          routeRevision: activeRoute.sendRevision }));
        await peer.reopen();
        const readLocal = selected => peer.storage.transaction(tx =>
          readLocalFriendsFilePreviewAdvertisement(tx, { api, lease: selected, nowMs: clock() }));
        const activeLease = lease(true);
        assert.equal((await readLocal(activeLease)).supported, true);
        const shorterCurrentLease = { ...activeLease, expiresAtMs: previewProof.expiresAtMs - 1 };
        assert.equal((await readLocal(shorterCurrentLease)).supported, true,
          'a fresh route lease must still recognize the exact signed publication while both are current');
        const otherRevision = { ...activeLease, routeBinding: { ...activeLease.routeBinding, receiveRevision: receiveRoute.receiveRevision + 1 } };
        assert.equal(await readLocal(otherRevision), null);
        withdraw = async () => {
          if (name === 'primary') {
            await assert.rejects(() => publish(false), { code: 'DM_RELAY_MAILBOX_CLOSED' });
            mailbox = await openRelayMailbox(options);
            targets.find(target => target.peer === peer).mailbox = mailbox;
          } else {
            assert.ok(await publish(false));
          }
          await peer.reopen();
          const stopped = await readLocal(lease(true));
          assert.equal(stopped.supported, false);
          assert.ok(stopped.issuedAtMs > previewProof.issuedAtMs);
          await assert.rejects(() => mailbox.publishFilePreviewCapability({ proof: previewProof }, guard), { code: 'DM_RELAY_MAILBOX_DENIED' });
          assert.equal(await senderBox.getFilePreviewCapability(lookup, guard), null);
        };
      }
      Object.assign(targets.at(-1), { expiresAtMs, lease, withdraw });
    }
    return { senderOptions, senderBox, targets, close() { senderBox.close(); targets.forEach(target => target.mailbox.close()); } };
  } catch (error) {
    senderBox.close();
    targets.forEach(target => target.mailbox.close());
    throw error;
  }
}

async function submitMember(api, sender, target, member, group, directory, primary) {
  const { peer } = target;
  const { originAuthorization } = member.manifest.file;
  const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: peer.local.profileId, recipientDeviceId: peer.local.deviceId, envelopeId: id() };
  const files = createNativeFriendsDirectFiles({ api, devices: { get: async () => sender.local },
    acquireRoute: async () => target.lease(false), attachments: { directory: () => directory, fileTTL: 60_000, supportsPeer: active,
      previewQualification } });
  const select = async () => {
    const targets = await files.fileOutbox.resolveTargets({ storage: sender.storage, profileId: address.senderProfileId,
      peerId: address.recipientProfileId, deviceId: address.senderDeviceId, peerDeviceId: address.recipientDeviceId,
      originAuthorization, pairRevision: 1, signal, requireCurrent: active });
    assert.equal(targets?.length, 1, 'No current exact file route for the native preview fixture');
    return targets[0];
  };
  let selected = await select();
  const { recipientAuthorization, expiresAtMs } = selected;
  const deliver = () => deliverRelayDMFile({ storage: nativeStorage(api, sender, peer), directory, address,
    fileId: member.manifest.file.fileId, originAuthorization, recipientAuthorization, expiresAtMs,
    relay: selected.relay, routeRevision: selected.routeRevision, group, preview: selected.preview, withCurrent: selected.withCurrent,
    requireCurrent: active, supportsRecipient: selected.supportsRecipient, signal });
  const readPrepared = () => {
    const storage = nativeStorage(api, sender, peer);
    return storage.transaction(tx => readStagedOutgoingDMFileFromTransaction(tx, { storage, address, nowMs: clock(),
      allowPreviewReplay: selected.preview?.allowPreviewReplay }));
  };
  assert.equal((await deliver()).status, 'relay-accepted');
  const packet = await readPrepared();
  const expectPreview = peer.name === 'qualified' && (!primary || group.index === 0);
  assert.equal(packet.preview === true, expectPreview);
  assert.equal(packet.ciphertext[0], api.CiphertextMessageType.Whisper);
  assert.ok(packet.ciphertext.length <= 40 * 1024);
  const withdrawBeforeRetry = primary && expectPreview;
  if (withdrawBeforeRetry) await target.withdraw();
  await sender.reopen();
  if (withdrawBeforeRetry) {
    selected = await select();
    const scope = { address, reference: packet.descriptor.reference, recipientAuthorization };
    assert.equal(selected.preview.supportsPreview(scope), false);
    assert.equal(selected.preview.allowPreviewReplay(scope), true);
  }
  if (primary) assert.equal((await deliver()).status, 'relay-accepted');
  assert.deepEqual((await readPrepared()).ciphertext, packet.ciphertext);
  return { member, group, address, reference: packet.descriptor.reference, packet };
}

function wireAddress(address) {
  return { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
}

function receiveCopy(api, sender, target, copy, directory) {
  const { peer, mailbox } = target;
  const { address, reference } = copy;
  const wire = wireAddress(address);
  const notices = [];
  let download = false;
  const files = createNativeFriendsDirectFiles({ api, devices: { get: async () => peer.local },
    acquireRoute: async () => target.lease(true), attachments: { directory: () => directory, fileTTL: 60_000, supportsPeer: active,
      shouldDownload: () => download, ...(peer.name === 'qualified' && { previewQualification }) } });
  const attachment = () => files.incoming({ lease: target.lease(true), profileId: address.recipientProfileId, peerId: address.senderProfileId,
    deviceId: address.recipientDeviceId, peerDeviceId: address.senderDeviceId, signal, requireCurrent: active });
  const receiver = () => createDMIncomingFileReceiver({ storage: nativeStorage(api, peer, sender), address, ...reference,
    ...attachment(), signal, requireCurrent: active,
    resolveReference: objectId => mailbox.fetchAttachmentReference({ ...wire, objectId }, guard),
    persist: context => persistReceivedFriendsFile({ directory, ...context,
      download: ({ offset, ciphertextBytes, consume }) => mailbox.downloadAttachment({ ...wire, objectId: context.reference.objectId,
        offset, ciphertextBytes, consume }, guard) }),
  });
  const process = (ordinary = false) => processRelayInboxPage({ inbox: mailbox, local: peer.local, signal, mayProceed: active,
    withHandoff: work => work(), ...(!ordinary && { selected: { ...wire, ...reference, packetDigest: hash(copy.packet.ciphertext) } }),
    onTextCommitted(_kind, notice) { if (notice) notices.push(notice); },
    async resolvePeer() {
      const pairs = new FriendsPairStore({ storage: peer.storage, localProfileId: peer.local.profileId });
      const { pair } = await pairs.readPair(peer.local.profileId, sender.local.profileId);
      return { storage: nativeStorage(api, peer, sender), requireCurrent: active, withCurrent: work => work(),
        receiptRoute: mailbox, receiptRouteRevision: target.lease(true).routeBinding.sendRevision, attachment: attachment(),
        notificationPair: { friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision } };
    } });
  return { process, receiver, wire, notices, downloadOriginal() { download = true; }, directory };
}

function proofResult(copy, receipt) {
  return { envelopeId: copy.address.envelopeId, sealedDigest: copy.member.manifest.ciphertextDigest,
    packetDigest: hash(copy.packet.ciphertext), recipientDeviceId: copy.address.recipientDeviceId,
    preview: copy.packet.preview === true, ...(receipt && { receiptDigest: hash(receipt) }) };
}

async function verifyStockWindows(input, sender, qualified, copy, previewDigest, cleanup, qualifiedOnly = false) {
  const script = path.join(__dirname, 'paw-preview-stock-window.cjs');
  const windows = [];
  const participants = qualifiedOnly ? [qualified] : [sender, qualified];
  assert.match(previewDigest, /^[a-f0-9]{64}$/);
  function launch(role, party, peer) {
    const control = path.join(input.directory, 'stock-' + role + '-' + randomBytes(8).toString('hex') + '.json');
    const payload = { home: party.stockHome, role, ownProfileId: party.local.profileId, ownDeviceId: party.local.deviceId,
      peerProfileId: peer.local.profileId, messageId: copy.member.manifest.file.messageId,
      ...(role === 'qualified' && { previewDigest, previewSize: copy.member.manifest.file.kind === 'video' ? [288, 162] : [96, 64] }),
      seed: { rootKey: role === 'sender' ? input.senderRootKey : input.recipientRootKey,
        deviceKey: input.primary[role].deviceKey, storageKey: party.key.toString('base64url'),
        ownRoster: role === 'sender' ? input.senderRoster : input.recipientRoster,
        peerRoster: role === 'sender' ? input.recipientRoster : input.senderRoster } };
    const expected = 'PAW_PREVIEW_STOCK_' + role.toUpperCase() + '_READY';
    const trace = [];
    const ready = new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [script], { windowsHide: true,
          env: { ...process.env, PAWTALK_PREVIEW_STOCK_CONTROL: control }, stdio: ['pipe', 'pipe', 'pipe'] });
        child.stdin.end(JSON.stringify(payload));
        const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
        let markerSeen = false;
        lines.on('line', line => { if (line === expected) { markerSeen = true; resolve(); } });
        child.stderr.on('data', data => {
          trace.push(data.toString('utf8'));
          if (trace.length > 12) trace.shift();
        });
        const closed = new Promise((settle, fail) => {
          child.once('error', fail);
          child.once('close', code => code === 0 && markerSeen ? settle()
            : fail(new Error(role + ' stock Paw exit ' + code + ', marker=' + markerSeen + '\n' + trace.join(''))));
        });
        closed.catch(reject);
        windows.push({ child, closed, control });
    });
    return ready;
  }
  let workError;
  try {
    for (const party of participants) {
      const target = path.join(party.stockHome, 'messenger', party.local.profileId);
      await fs.mkdir(target, { recursive: true });
      for (const suffix of ['', '-wal', '-shm']) {
        try { await fs.copyFile(party.db + suffix, path.join(target, 'messenger.db' + suffix)); }
        catch (error) { if (suffix === '' || error.code !== 'ENOENT') throw error; }
      }
      // The stock Paw has no development transport configured. This is a
      // read-only UI qualification snapshot; it never sends or advances Signal.
    }
    await Promise.race([Promise.all(participants.map(party => launch(party.name, party,
      party === sender ? qualified : sender))),
      delay(25_000).then(() => assert.fail('Timed out waiting for stock Paw windows'))]);
  } catch (error) {
    workError = error;
  } finally {
    const closed = await Promise.allSettled(windows.map(async window => {
      try { await fs.writeFile(window.control + '.close', '1', { flag: 'wx' }); }
      catch { window.child.kill(); }
      const timer = setTimeout(() => window.child.kill(), 3_000);
      try { await window.closed; } finally { clearTimeout(timer); }
    }));
    let fixtureRoot;
    let rootError;
    try { fixtureRoot = await fs.realpath(input.directory); }
    catch (error) { rootError = error; }
    const removed = await Promise.allSettled(participants.map(async party => {
      if (rootError) throw rootError;
      const expected = path.join(fixtureRoot, 'stock-' + party.name);
      assert.equal(path.resolve(party.stockHome), path.join(path.resolve(input.directory), 'stock-' + party.name),
        'Refusing to remove a non-fixture stock snapshot');
      let actual;
      try { actual = await fs.realpath(party.stockHome); }
      catch (error) {
        if (error.code !== 'ENOENT') throw error;
        await assert.rejects(fs.lstat(party.stockHome), { code: 'ENOENT' });
        return;
      }
      assert.equal(actual, expected, 'Refusing to remove a redirected stock snapshot');
      await fs.rm(actual, { recursive: true });
      await assert.rejects(fs.lstat(party.stockHome), { code: 'ENOENT' });
    }));
    cleanup.verified = closed.every(result => result.status === 'fulfilled') &&
      removed.every(result => result.status === 'fulfilled');
    const errors = [workError, ...closed.filter(result => result.status === 'rejected').map(result => result.reason),
      ...removed.filter(result => result.status === 'rejected').map(result => result.reason)].filter(Boolean);
    if (errors.length) throw new AggregateError(errors,
      'Stock Paw snapshot verification or cleanup failed:\n' + errors.map(error => error.stack || String(error)).join('\n'));
  }
}

async function sendFromStockPaw(input, sender, qualified, member, existingEnvelopes) {
  // Transfer ownership of the one writable sender database. A second active
  // Signal writer must never run from a copied SQLCipher snapshot.
  const home = sender.stockHome;
  const target = path.join(home, 'messenger', sender.local.profileId);
  assert.equal(member.manifest.file.kind, 'video');
  assert.equal(member.manifest.file.mediaType, 'video/webm');
  const sourcePath = path.join(input.directory, 'stock-sender-original.webm');
  const control = path.join(input.directory, 'stock-live-' + randomBytes(8).toString('hex') + '.json');
  const moved = [];
  let child, closed, workError, packet, freshAddress;
  const trace = [];
  await sender.storage.close();
  try {
    await fs.mkdir(target, { recursive: true });
    await fs.writeFile(sourcePath, member.original, { flag: 'wx' });
    for (const suffix of ['', '-wal', '-shm']) {
      try {
        const from = sender.db + suffix;
        const to = path.join(target, 'messenger.db' + suffix);
        await fs.rename(from, to);
        moved.push({ from, to });
      } catch (error) { if (suffix === '' || error.code !== 'ENOENT') throw error; }
    }
    const relay = input.alternate;
    const payload = { home, role: 'sender', ownProfileId: sender.local.profileId, ownDeviceId: sender.local.deviceId,
      peerProfileId: qualified.local.profileId, messageId: id(),
      seed: { rootKey: input.senderRootKey, deviceKey: input.primary.sender.deviceKey,
        storageKey: sender.key.toString('base64url'), ownRoster: input.senderRoster, peerRoster: input.recipientRoster },
      liveSender: { sourcePath, recipientDeviceId: qualified.local.deviceId,
        relay: { origin: relay.origin, certPem: relay.certPem, expected: relay.sender.expected } } };
    child = spawn(process.execPath, [path.join(__dirname, 'paw-preview-stock-window.cjs')], { windowsHide: true,
      env: { ...process.env, PAWTALK_PREVIEW_STOCK_CONTROL: control }, stdio: ['pipe', 'pipe', 'pipe'] });
    child.stdin.end(JSON.stringify(payload));
    let markerSeen = false;
    const sent = new Promise((resolve, reject) => {
      createInterface({ input: child.stdout, crlfDelay: Infinity }).on('line', line => {
        if (line === 'PAW_PREVIEW_STOCK_SENDER_SENT') { markerSeen = true; resolve(); }
      });
      child.stderr.on('data', data => {
        trace.push(data.toString('utf8'));
        if (trace.length > 12) trace.shift();
      });
      child.once('error', reject);
    });
    closed = new Promise((resolve, reject) => child.once('close', code => code === 0 && markerSeen ? resolve()
      : reject(new Error('Live stock Paw exit ' + code + ', marker=' + markerSeen + '\n' + trace.join('')))));
    closed.catch(() => {});
    await Promise.race([sent, closed.then(() => assert.fail('Live stock Paw closed before queueing')),
      delay(30_000).then(() => assert.fail('Timed out waiting for live stock Paw send'))]);
    const receiver = await openRelayMailbox(mailboxOptions(relay, 'alternate', qualified));
    try {
      const deadline = Date.now() + 18_000;
      while (Date.now() < deadline) {
        const page = await receiver.pending(null, guard);
        const fresh = page.items.find(item => item.senderId === sender.local.profileId &&
          item.senderDeviceId === sender.local.deviceId && !existingEnvelopes.has(item.envelopeId));
        if (fresh) { freshAddress = fresh; packet = await receiver.fetch(fresh, guard); break; }
        await delay(100);
      }
    } finally { receiver.close(); }
    assert.ok(packet, 'Stock Paw queued the file but Go Relay did not receive its ciphertext');
  } catch (error) { workError = error; }
  finally {
    let closeError;
    if (child) {
      try {
        await fs.writeFile(control + '.close', '1', { flag: 'wx' });
        const timer = setTimeout(() => child.kill(), 3_000);
        try { await closed; } finally { clearTimeout(timer); }
      } catch (error) {
        child.kill();
        await Promise.race([closed.catch(() => {}), delay(3_000)]);
        closeError = error;
      }
    }
    let restoreError;
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      try {
        const fixtureRoot = await fs.realpath(input.directory);
        const expected = path.join(fixtureRoot, 'stock-sender');
        assert.equal(path.resolve(home), path.join(path.resolve(input.directory), 'stock-sender'),
          'Refusing to remove a non-fixture live stock home');
        assert.equal(await fs.realpath(home), expected, 'Refusing to remove a redirected live stock home');
        for (const item of moved.reverse()) await fs.rename(item.to, item.from);
        for (const suffix of ['', '-wal', '-shm']) {
          await assert.rejects(fs.lstat(path.join(target, 'messenger.db' + suffix)), { code: 'ENOENT' });
        }
        await fs.rm(expected, { recursive: true });
        await assert.rejects(fs.lstat(home), { code: 'ENOENT' });
        await fs.rm(sourcePath, { force: true });
        sender.storage = sender.open('open');
      } catch (error) { restoreError = error; }
    }
    const errors = [workError, closeError, restoreError].filter(Boolean);
    if (errors.length) throw new AggregateError(errors,
      'Live stock sender or exclusive database handoff failed:\n' + errors.map(error => error.stack || String(error)).join('\n') +
      '\nChild trace:\n' + trace.join(''));
  }
  return { address: freshAddress, packet };
}

async function verifyPendingThumbnailIPC({ sender, peer, sibling, directory, copy, pending, notice, preload }) {
  let localProfileId = peer.local.profileId;
  let localDeviceId = peer.local.deviceId;
  let documentCurrent = true;
  let visible = true;
  let originalReads = 0;
  const unexpectedOriginal = () => { originalReads++; throw new Error('Pending preview tried to read the original'); };
  const history = createFriendsHistoryService({
    readIdentity: () => ({ ...peer.profile, profileId: localProfileId }),
    openStore: async profileId => {
      assert.equal(profileId, peer.local.profileId);
      return { transaction: peer.storage.transaction.bind(peer.storage), async close() {} };
    },
    readRelaySelectionDevice: async profileId => profileId === peer.local.profileId ? { profileId, deviceId: localDeviceId } : null,
    mayRead: () => visible && active(), now: clock,
    attachmentFiles: { directory: () => directory, thumbnail: unexpectedOriginal, preview: unexpectedOriginal },
  });
  const window = new BrowserWindow({ show: false, webPreferences: { preload, contextIsolation: true, sandbox: true, nodeIntegration: false } });
  const channels = [];
  const authorized = event => {
    assert.equal(event.sender, window.webContents);
    assert.equal(event.senderFrame, window.webContents.mainFrame);
  };
  const invoke = (name, input) => window.webContents.executeJavaScript(`window.previewFixture.${name}(${JSON.stringify(input)})`);
  try {
    registerFriendsHistoryIPC({ ipcMain: { handle(channel, handler) { ipcMain.handle(channel, handler); channels.push(channel); } },
      authorized, history, captureAttachmentDocument(event) {
        authorized(event);
        return { confirm: () => documentCurrent && !window.isDestroyed() && event.senderFrame === window.webContents.mainFrame };
      } });
    await window.loadURL('data:text/html;charset=utf-8,<title>Friends pending preview fixture</title>');
    const peerId = sender.local.profileId;
    const messageId = copy.member.manifest.file.messageId;
    const selection = { peerId, messageId, thumbnail: true };
    const conversation = await invoke('conversation', { peerId });
    assert.equal(conversation.status, 'ready');
    const row = conversation.items.find(item => item.messageId === messageId);
    assert.ok(row, 'an independently verified pending file should be present in ordinary history');
    assert.equal(row.attachmentThumbnailAvailable === true, !!pending.preview);
    const target = { profileId: peer.local.profileId, ...notice };
    assert.deepEqual(await history.readNotificationTarget(target, true), { silent: false, canMarkRead: false });
    assert.equal(await history.markNotificationRead(target, active), false);
    const preview = await invoke('thumbnail', selection);
    if (pending.preview) {
      const expectedSize = copy.member.manifest.file.kind === 'video' ? [288, 162] : [96, 64];
      assert.equal(preview.status, 'ready');
      assert.equal(preview.mediaType, 'image/jpeg');
      assert.deepEqual(Object.keys(preview).sort(), ['bytes', 'mediaType', 'status']);
      assert.deepEqual(Buffer.from(preview.bytes), Buffer.from(pending.preview.bytes, 'base64'));
      assert.deepEqual(await window.webContents.executeJavaScript(`(async () => {
        const { bytes, mediaType } = await window.previewFixture.thumbnail(${JSON.stringify(selection)});
        const image = await createImageBitmap(new Blob([bytes], { type: mediaType }));
        try { return [image.width, image.height]; } finally { image.close(); }
      })()`), expectedSize);
      assert.deepEqual(await invoke('thumbnail', { peerId, messageId }), { status: 'none' });
      assert.deepEqual(await invoke('thumbnail', { ...selection, peerId: id() }), { status: 'none' });
      documentCurrent = false;
      assert.deepEqual(await invoke('thumbnail', selection), { status: 'locked' });
      documentCurrent = true;
      localDeviceId = sibling.local.deviceId;
      assert.deepEqual(await invoke('thumbnail', selection), { status: 'none' });
      localDeviceId = peer.local.deviceId;
      localProfileId = sender.local.profileId;
      assert.notEqual((await invoke('thumbnail', selection)).status, 'ready');
      localProfileId = peer.local.profileId;
      visible = false;
      await history.invalidate();
      assert.deepEqual(await invoke('thumbnail', selection), { status: 'locked' });
    } else {
      assert.deepEqual(preview, { status: 'none' });
    }
    visible = false;
    assert.equal(await history.readNotificationTarget(target, true), null, 'locked history cannot supply a Windows toast');
    assert.equal(originalReads, 0);
    assert.equal(await peer.storage.transaction(tx => readStoredDMIncomingFile(tx, { profileId: peer.local.profileId, peerId, messageId })), null);
    assert.deepEqual(await fs.readdir(directory), []);
  } finally {
    for (const channel of channels) ipcMain.removeHandler(channel);
    if (!window.isDestroyed()) window.destroy();
    await history.close();
  }
}

app.whenReady().then(async () => {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const attachedRequests = [];
  const originalRequest = https.request;
  https.request = function(url, options, ...args) {
    const request = originalRequest.call(this, url, options, ...args);
    const originalEnd = request.end;
    request.end = function(body, ...rest) {
      if (Buffer.isBuffer(body) && body[0] === 0x7b) {
        const payload = JSON.parse(body.toString('utf8'));
        if (payload.op === 'submitWithAttachments') {
          attachedRequests.push({ route: new URL(url).hostname, bytes: body.length });
        }
      }
      return originalEnd.call(this, body, ...rest);
    };
    return request;
  };
  const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  const native = require(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
  const parties = [];
  let primary, alternate;
  const physicalMarkers = [];
  let physicalScan;
  try {
    for (const name of ['sender', 'qualified', 'legacy']) parties.push(await party(input, name, api, native));
    const [sender, ...recipients] = parties;
    if (qualifyStockWindows) {
      await confirmRouteOffers(input.primary, 'primary', sender, recipients);
      await confirmRouteOffers(input.alternate, 'alternate', sender, recipients);
    }
    const friendship = qualifyStockWindows ? await signedFriendship(sender, recipients[0], input.alternate.consents[0].requestId) : null;
    if (friendship) await seedFriendship(sender, recipients[0], friendship);
    else await seedSyntheticFriendship(sender, recipients[0]);
    for (const recipient of recipients) {
      if (friendship) await seedFriendship(recipient, sender, friendship);
      else await seedSyntheticFriendship(recipient, sender);
      await exchangeFixturePreKeys({ api, sender, recipient, senderPin: sender.proof.signalPublicKey, recipientPin: recipient.proof.signalPublicKey, clock });
    }
    const originAuthorization = hash(signatureFrame('pawtalk-friends-file-origin-v1', sender.local.profileId,
      sender.local.deviceId, recipients[0].local.profileId));
    const sealed = path.join(input.directory, 'sender-sealed');
    await fs.mkdir(sealed, { recursive: true });
    const members = [await sealMember(sealed, input.directory, sender, recipients[0], originAuthorization, 0)];
    const video = await recordVideoFixture();
    try {
      assert.ok(video.length > 0 && video.length <= 2 * 1024 * 1024);
      members.push(await sealMember(sealed, input.directory, sender, recipients[0], originAuthorization, 1,
        { sourceBytes: video, kind: 'video', mediaType: 'video/webm' }));
    } finally { video.fill(0); }
    physicalMarkers.push(Buffer.from(members[0].original.subarray(8, Math.min(members[0].original.length, 136))));
    physicalMarkers.push(Buffer.from(members[1].original.subarray(8, Math.min(members[1].original.length, 136))));
    await assertNoOriginalInSealedMedia(sealed, members.map(member => member.original));
    const sealedNames = (await fs.readdir(sealed)).sort();
    const controller = new AbortController();
    await assert.rejects(encodeFriendsOutgoingFilePreview({ ...previewQualification, directory: sealed, manifest: members[0].manifest,
      signal: controller.signal, requireCurrent() { controller.abort(); return false; } }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
    assert.deepEqual((await fs.readdir(sealed)).sort(), sealedNames);
    let activeChecks = 0;
    await assert.rejects(encodeFriendsOutgoingFilePreview({ ...previewQualification, directory: sealed, manifest: members[0].manifest,
      signal: new AbortController().signal, requireCurrent() { return ++activeChecks < 5; } }), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
    assert.ok(activeChecks >= 5, 'Cancellation was checked repeatedly during preview processing');
    assert.deepEqual((await fs.readdir(sealed)).sort(), sealedNames);
    await assertNoOriginalInSealedMedia(sealed, members.map(member => member.original));
    const stress = await sealMember(sealed, input.directory, sender, recipients[0], originAuthorization, 2,
      { width: 1536, height: 1024, noisy: true });
    assert.ok(stress.original.length > 1024 * 1024 && stress.original.length <= 2 * 1024 * 1024,
      'The stress PNG must exercise the bounded thumbnail source near its 2 MiB limit');
    const stressFile = path.join(sealed, outgoingFriendsMediaDescriptor(stress.manifest).name);
    const cancelAfterRead = new AbortController();
    const originalOpen = fs.open;
    let verifiedReadBytes = 0;
    try {
      fs.open = async function(file, ...args) {
        const handle = await originalOpen.call(this, file, ...args);
        if (path.resolve(file) === path.resolve(stressFile)) {
          const originalRead = handle.read.bind(handle);
          handle.read = async (...readArgs) => {
            const result = await originalRead(...readArgs);
            if (result.bytesRead > 0 && !verifiedReadBytes) {
              verifiedReadBytes = result.bytesRead;
              cancelAfterRead.abort();
            }
            return result;
          };
        }
        return handle;
      };
      await assert.rejects(encodeFriendsOutgoingFilePreview({ ...previewQualification, directory: sealed,
        manifest: stress.manifest, signal: cancelAfterRead.signal, requireCurrent: active }), { name: 'AbortError' });
    } finally { fs.open = originalOpen; }
    assert.ok(verifiedReadBytes > 0, 'Cancellation followed a real encrypted-file read');
    physicalMarkers.push(Buffer.from(stress.original.subarray(8, 136)));
    assert.deepEqual((await fs.readdir(sealed)).sort(), [...sealedNames, path.basename(stressFile)].sort());
    const previewRSSBefore = process.memoryUsage().rss;
    let previewRSSPeak = previewRSSBefore;
    for (let attempt = 0; attempt < 8; attempt++) {
      const jpeg = await encodeFriendsOutgoingFilePreview({ ...previewQualification, directory: sealed,
        manifest: attempt < 4 ? members[0].manifest : stress.manifest, signal, requireCurrent: active });
      assert.ok(jpeg?.length > 0 && jpeg.length <= 12 * 1024);
      previewRSSPeak = Math.max(previewRSSPeak, process.memoryUsage().rss);
      jpeg.fill(0);
    }
    assert.ok(previewRSSPeak - previewRSSBefore < 128 * 1024 * 1024,
      `Repeated small and near-limit native previews grew main-process RSS by ${previewRSSPeak - previewRSSBefore} bytes`);
    await assertNoOriginalInSealedMedia(sealed, [stress.original]);
    stress.original.fill(0);
    await fs.unlink(stressFile);
    if (process.env.PAWTALK_TEST_PREVIEW_RESOURCE_METRICS) {
      await fs.writeFile(process.env.PAWTALK_TEST_PREVIEW_RESOURCE_METRICS, JSON.stringify({
        previewCount: 8, originalBytes: members[0].original.length, largeSourceBytes: stress.manifest.file.plaintextBytes,
        mainRSSBefore: previewRSSBefore, mainRSSPeak: previewRSSPeak,
        cancelledCurrentChecks: activeChecks, cancelledAfterRealReadBytes: verifiedReadBytes,
        scannedSealedFiles: sealedNames.length + 1,
      }, null, 2) + '\n', { flag: 'wx' });
    }
    const groupId = id();
    const commitments = members.map(({ manifest }) => ({ messageId: manifest.file.messageId, manifestDigest: dmFileManifestDigest(manifest) }));
    const submitGallery = async (route, primary) => {
      const copies = [];
      for (const [index, member] of members.entries()) {
        const group = { groupId, index, members: commitments, captionDigest: dmFileCaptionDigest(caption), ...(index === 0 && { caption }) };
        for (const target of route.targets) copies.push(await submitMember(api, sender, target, member, group, sealed, primary));
      }
      return copies;
    };

    primary = await openRoute(api, input.primary, 'primary', sender, recipients);
    const primaryCopies = await submitGallery(primary, true);
    primary.close();
    primary = undefined;
    alternate = await openRoute(api, input.alternate, 'alternate', sender, recipients);
    assert.notEqual(input.primary.sender.expected.relayId, input.alternate.sender.expected.relayId);
    assert.notEqual(input.primary.sender.expected.generationId, input.alternate.sender.expected.generationId);
    assert.notEqual(input.primary.sender.expected.fingerprint, input.alternate.sender.expected.fingerprint);
    for (const consent of input.primary.consents) {
      await assert.rejects(alternate.senderBox.lookupDirectConsent({ digest: consent.digest }, guard), { code: 'DM_RELAY_MAILBOX_DENIED' });
    }
    const alternateCopies = await submitGallery(alternate);
    for (const [name, expected] of [['primary', 12], ['alternate', 4]]) {
      const observed = attachedRequests.filter(item => item.route === `preview-${name}.pawtalk.net`);
      assert.equal(observed.length, expected, `${name} complete attachment submission count`);
      assert.ok(observed.every(item => item.bytes <= 64 * 1024), `${name} complete attachment request exceeded 64 KiB`);
    }
    if (process.env.PAWTALK_TEST_PREVIEW_WIRE_METRICS) {
      await fs.writeFile(process.env.PAWTALK_TEST_PREVIEW_WIRE_METRICS, JSON.stringify(Object.fromEntries(
        ['primary', 'alternate'].map(name => [name, {
          count: attachedRequests.filter(item => item.route === `preview-${name}.pawtalk.net`).length,
          maximumBytes: Math.max(...attachedRequests.filter(item => item.route === `preview-${name}.pawtalk.net`).map(item => item.bytes)),
        }]))), { flag: 'wx' });
    }
    const receive = [];
    const noticesByDevice = new Map();
    for (const copy of alternateCopies) {
      const target = alternate.targets.find(item => item.peer.local.deviceId === copy.address.recipientDeviceId);
      const directory = path.join(input.directory, target.peer.name + '-received');
      await fs.mkdir(directory, { recursive: true });
      const incoming = receiveCopy(api, sender, target, copy, directory);
      const fetched = await target.mailbox.fetch(incoming.wire, guard);
      assert.deepEqual(fetched.ciphertext, copy.packet.ciphertext);
      receive.push({ copy, target, incoming, fetched });
    }
    for (const target of alternate.targets) {
      const { incoming } = receive.find(item => item.target === target);
      assert.deepEqual(await incoming.process(true), { processed: 0, deferred: 2, skipped: 0, failed: 0, nextCursor: null });
      assert.equal(incoming.notices.length, 2, 'one candidate per first visible gallery item');
      noticesByDevice.set(target.peer.local.deviceId, incoming.notices);
    }
    await Promise.all(recipients.map(recipient => recipient.reopen()));
    const preload = path.join(input.directory, 'pending-preview-preload.cjs');
    await fs.writeFile(preload, `const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('previewFixture', {
  conversation: input => ipcRenderer.invoke('friends-conversation-open', input),
  thumbnail: input => ipcRenderer.invoke('friends-attachment-preview', input),
});`, { flag: 'wx' });
    let stockPreviewDigest;
    for (const { copy, target, incoming, fetched } of receive) {
      assert.deepEqual(await incoming.process(), { processed: 0, deferred: 1, skipped: 0, failed: 0, nextCursor: null });
      const pending = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.equal(pending.pending, true);
      assert.equal(pending.receipt, undefined);
      assert.equal(!!pending.preview, target.peer.name === 'qualified');
      if (pending.preview) {
        const jpeg = Buffer.from(pending.preview.bytes, 'base64');
        if (target.peer.name === 'qualified') physicalMarkers.push(Buffer.from(jpeg));
        if (target.peer.name === 'qualified' && copy.group.index === 1) stockPreviewDigest = hash(jpeg);
        const image = nativeImage.createFromBuffer(jpeg);
        assert.ok(jpeg.length <= 12 * 1024 && !image.isEmpty());
        if (copy.member.manifest.file.kind === 'video') {
          assert.deepEqual(image.getSize(), { width: 288, height: 162 });
          const bitmap = image.toBitmap();
          const colors = new Set();
          for (let offset = 0; offset < bitmap.length; offset += 64) colors.add(bitmap.readUInt32LE(offset));
          assert.ok(colors.size >= 2, 'The authenticated video poster is not a blank frame');
        } else {
          assert.deepEqual(image.getSize(), { width: 96, height: 64 });
          const source = nativeImage.createFromBuffer(copy.member.original).toBitmap();
          assert.ok(Math.abs(source[0] - image.toBitmap()[0]) <= 3);
        }
      }
      const notices = noticesByDevice.get(target.peer.local.deviceId);
      const notice = notices.find(item => item.messageId === copy.member.manifest.file.messageId);
      assert.ok(notice && notice.kind === 'attachment' && notice.groupId === groupId);
      await verifyPendingThumbnailIPC({ sender, peer: target.peer, sibling: recipients.find(peer => peer !== target.peer),
        directory: incoming.directory, copy, pending, notice, preload });
    }
    let stockProof;
    if (qualifyStockWindows) {
      const qualified = recipients.find(peer => peer.name === 'qualified');
      async function assertStockSourceFriendship() {
        for (const [party, other] of [[sender, qualified], [qualified, sender]]) {
          const stored = await new FriendsPairStore({ storage: party.storage, localProfileId: party.local.profileId })
            .readPair(party.local.profileId, other.local.profileId);
          assert.equal(stored.pair?.friendSinceMs > 0 && stored.pair?.blocked === false, true,
            'Stock snapshot source SQLCipher lacks the exact confirmed friendship');
          console.error('PREVIEW_STOCK_SOURCE_PAIR ' + JSON.stringify({ role: party.name,
            peerId: other.local.profileId, friendSinceMs: stored.pair.friendSinceMs, revision: stored.pair.revision }));
        }
      }
      const first = alternateCopies.find(copy => copy.address.recipientDeviceId === qualified.local.deviceId && copy.group.index === 1);
      assert.ok(first && first.member.manifest.file.kind === 'video' && first.packet.preview === true);
      await assertStockSourceFriendship();
      await Promise.all([sender.storage.close(), qualified.storage.close()]);
      const cleanup = { verified: false };
      try { await verifyStockWindows(input, sender, qualified, first, stockPreviewDigest, cleanup); }
      finally {
        if (cleanup.verified) {
          sender.storage = sender.open('open');
          qualified.storage = qualified.open('open');
        }
      }
      await stageStockConsent(input.alternate, 'alternate', sender, qualified, friendship);
      const live = await sendFromStockPaw(input, sender, qualified, members[1],
        new Set(alternateCopies.map(copy => copy.address.envelopeId)));
      assert.ok(live.packet.ciphertext.length > 0, 'Stock Paw must upload an authenticated packet');
      const target = alternate.targets.find(item => item.peer === qualified);
      const stockCopy = { address: { senderProfileId: live.address.senderId,
        senderDeviceId: live.address.senderDeviceId, recipientProfileId: qualified.local.profileId,
        recipientDeviceId: qualified.local.deviceId, envelopeId: live.address.envelopeId },
      packet: { ciphertext: live.packet.ciphertext }, reference: {} };
      const directory = path.join(input.directory, 'stock-received');
      await fs.mkdir(directory, { recursive: true });
      const incoming = receiveCopy(api, sender, target, stockCopy, directory);
      await incoming.process(true);
      const notice = incoming.notices.find(item => item.kind === 'attachment');
      assert.ok(notice?.messageId, 'Qualified device must authenticate the stock Paw file');
      const selection = { profileId: qualified.local.profileId, peerId: sender.local.profileId,
        deviceId: qualified.local.deviceId, messageId: notice.messageId };
      const pendingTransfer = await qualified.storage.transaction(tx => readPendingDMIncomingFileTransfer(tx, selection));
      assert.ok(pendingTransfer && pendingTransfer.envelopeId === live.address.envelopeId,
        'Protected pending transfer must bind the exact stock Paw envelope');
      Object.assign(stockCopy.reference, pendingTransfer);
      stockCopy.packet.preview = true;
      const pending = await incoming.receiver().finish(hash(live.packet.ciphertext));
      assert.equal(pending.pending, true);
      assert.ok(pending.preview?.bytes, 'Qualified device must decode a preview without original download');
      const presentation = await qualified.storage.transaction(tx => readStoredDMIncomingFilePresentation(tx, selection));
      assert.ok(presentation?.thumbnail?.manifest);
      const otherDevice = await qualified.storage.transaction(tx => readStoredDMIncomingFilePresentation(tx,
        { ...selection, deviceId: sender.local.deviceId }));
      assert.equal(otherDevice?.hasThumbnail, false, 'a different device must not advertise this thumbnail');
      assert.equal(otherDevice?.thumbnail, undefined);
      assert.equal(presentation.thumbnail.manifest.file.kind, 'video');
      stockCopy.member = { manifest: presentation.thumbnail.manifest, original: members[1].original };
      const jpegDigest = hash(Buffer.from(pending.preview.bytes, 'base64'));
      await assertStockSourceFriendship();
      await qualified.storage.close();
      const previewCleanup = { verified: false };
      try { await verifyStockWindows(input, sender, qualified, stockCopy, jpegDigest, previewCleanup, true); }
      finally {
        if (previewCleanup.verified) qualified.storage = qualified.open('open');
      }
      await fs.writeFile(input.metadataOK, Buffer.of(1), { flag: 'wx' });
      incoming.downloadOriginal();
      const completed = await incoming.process();
      assert.equal(completed.processed, 1, 'Qualified device must publish one exact receipt after explicit original download');
      const received = await incoming.receiver().finish(hash(live.packet.ciphertext));
      assert.ok(received.receipt?.length && received.duplicate === true);
      const saved = await qualified.storage.transaction(tx => readStoredDMIncomingFile(tx, selection));
      assert.ok(saved?.manifest && saved?.address);
      const original = await previewReceivedFriendsFile({ directory, address: saved.address,
        manifest: saved.manifest, requireCurrent: active, signal });
      assert.deepEqual(Buffer.from(original.bytes), members[1].original);
      const reverse = { senderProfileId: stockCopy.address.recipientProfileId,
        senderDeviceId: stockCopy.address.recipientDeviceId, recipientProfileId: stockCopy.address.senderProfileId,
        recipientDeviceId: stockCopy.address.senderDeviceId, envelopeId: stockCopy.address.envelopeId };
      const receipt = await alternate.senderBox.fetch(wireAddress(reverse), guard);
      assert.deepEqual(receipt.ciphertext, received.receipt);
      assert.deepEqual(await acceptDiscoveredDMEnvelope({ address: reverse, ciphertext: receipt.ciphertext,
        storage: nativeStorage(api, sender, qualified), requireCurrent: active }), { kind: 'receipt', duplicate: false });
      stockProof = proofResult(stockCopy, received.receipt);
    }
    assert.deepEqual((await fs.readdir(sealed)).sort(), sealedNames);
    await alternate.targets.find(target => target.peer.name === 'qualified').withdraw();
    for (const { incoming, fetched } of receive) {
      const pending = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.equal(pending.pending, true);
      assert.equal(pending.preview, undefined);
    }
    if (!qualifyStockWindows) await fs.writeFile(input.metadataOK, Buffer.of(1), { flag: 'wx' });

    const receipts = [];
    for (const { copy, target, incoming, fetched } of receive) {
      incoming.downloadOriginal();
      assert.deepEqual(await incoming.process(), { processed: 1, deferred: 0, skipped: 0, failed: 0, nextCursor: null });
      const result = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.ok(result.receipt?.length && result.duplicate === true);
      const again = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.deepEqual(again, { receipt: result.receipt, duplicate: true });
      const { address, manifest, group } = await target.peer.storage.transaction(tx => readStoredDMIncomingFile(tx, {
        profileId: target.peer.local.profileId, peerId: sender.local.profileId, messageId: copy.member.manifest.file.messageId,
      }));
      assert.deepEqual(group, copy.group);
      const original = await previewReceivedFriendsFile({ directory: incoming.directory, address, manifest, requireCurrent: active, signal });
      assert.deepEqual(Buffer.from(original.bytes), copy.member.original);
      const reverse = { senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
        recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
      const received = await alternate.senderBox.fetch(wireAddress(reverse), guard);
      assert.deepEqual(received.ciphertext, result.receipt);
      assert.deepEqual(await acceptDiscoveredDMEnvelope({ address: reverse, ciphertext: received.ciphertext,
        storage: nativeStorage(api, sender, target.peer), requireCurrent: active }), { kind: 'receipt', duplicate: false });
      receipts.push(proofResult(copy, result.receipt));
    }
    assert.equal(receive.flatMap(({ incoming }) => incoming.notices).length, 4, 'replays and download do not offer again');
    console.log(JSON.stringify({ primary: primaryCopies.map(copy => proofResult(copy)),
      alternate: stockProof ? [...receipts, stockProof] : receipts,
      previewMainRSS: { baseline: previewRSSBefore, peak: previewRSSPeak },
      ...(qualifyStockWindows && { stockWindows: true }) }));
  } finally {
    https.request = originalRequest;
    primary?.close();
    alternate?.close();
    for (const device of parties) { await device.storage.close(); device.key.fill(0); }
    if (physicalMarkers.length) physicalScan = await assertNoPlaintextInFixture(input.directory, physicalMarkers);
    for (const marker of physicalMarkers) marker.fill(0);
  }
  if (process.env.PAWTALK_TEST_PREVIEW_RESOURCE_METRICS) {
    const metricsPath = process.env.PAWTALK_TEST_PREVIEW_RESOURCE_METRICS;
    const metrics = JSON.parse(await fs.readFile(metricsPath, 'utf8'));
    metrics.scannedFixtureFiles = physicalScan?.scanned ?? 0;
    metrics.unreadableFixtureFiles = physicalScan?.unreadable ?? [];
    metrics.vanishedChromiumTemps = physicalScan?.vanishedChromiumTemps ?? [];
    await fs.writeFile(metricsPath, JSON.stringify(metrics, null, 2) + '\n');
  }
}).then(() => app.exit(0), error => {
  console.error(error.stack);
  app.exit(1);
});
