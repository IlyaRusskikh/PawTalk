import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { verifyInstalledCommunityJoin } from './friends-stock-community-join-result.mjs';
import { installedFriendsClient } from './installed-friends-client.mjs';
import { dm03DialogReview } from './friends-dm03-installed-dialog.mjs';

// Go owns the authenticated Relay. The stock fixture issues invitations here;
// managed QA supplies invitations issued by the installed Manager and Server.
// Only invitation strings cross into the installed Client; neither Friends private root nor storage
// key is exported from, or injected into, either installed profile.
assert.equal(process.platform, 'win32');
assert.equal(process.arch, 'x64');
assert.equal(process.env.GITHUB_ACTIONS, 'true');
assert.equal(process.env.CI, 'true');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_QA, 'qualified-native-candidate');
assert.equal(process.env.PAWTALK_FRIENDS_STOCK_RELAY_E2E, '1');
const input = JSON.parse(readFileSync(0, 'utf8'));
const require = createRequire(import.meta.url);
assert.equal(input.profiles.length, 2);
assert.notEqual(input.profiles[0], input.profiles[1]);
assert.ok(input.installed && input.profiles.every(path.isAbsolute));
if (input.dm03SiblingProfile !== undefined) {
  assert.ok(path.isAbsolute(input.dm03SiblingProfile));
  assert.ok(!input.profiles.includes(input.dm03SiblingProfile), 'DM-03 sibling must use a separate installed profile');
}
if (input.dm03TextQualification === true) {
  assert.equal(input.managed, true, 'DM-03 text qualification requires the installed Manager issuer');
  assert.ok(input.dm03SiblingProfile && input.barrierDir,
    'DM-03 text qualification requires a third installed SQLCipher profile and Manager barriers');
}
const managed = input.managed === true;
// The ordinary source-built installer is verified against the production
// profile, which deliberately omits the unpublished B38 qualification lane.
const ordinaryStage = process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === 'source-stage-e2e';
assert.ok(process.env.PAWTALK_FRIENDS_ORDINARY_ACTIVE_QA === undefined || ordinaryStage);
assert.ok(!managed || !ordinaryStage, 'Managed B38 QA requires the qualified profile');
const communityAvailability = ordinaryStage ? 'unavailable' : 'ready';
const publicationProbe = managed ? null : new URL(input.publicationProbe);
if (managed) {
  assert.equal(input.invitations?.length, 2);
  assert.equal(input.communityInvitations?.length, 2);
  assert.match(input.communityServerId ?? '', /^[a-f0-9]{32}$/u);
  assert.match(input.communityHostFingerprint ?? '', /^[a-f0-9]{64}$/u);
  const { parseCommonCommunityHostBundle } = require('../electron/friends-common-community-host-pin.cjs');
  const host = parseCommonCommunityHostBundle(input.communityHostBundle);
  assert.equal(host.scope.serverId, input.communityServerId);
  assert.equal(host.scope.relayId, input.relayId);
  assert.equal(host.scope.generationId, input.generationId);
  assert.equal(host.issuerKeyId, input.communityHostFingerprint);
  assert.ok(path.isAbsolute(input.barrierDir ?? ''), 'Managed QA requires a local admission barrier');
  assert.match(input.relayId ?? '', /^[a-f0-9]{64}$/u);
  assert.match(input.generationId ?? '', /^[a-f0-9]{64}$/u);
} else {
  assert.equal(publicationProbe.protocol, 'http:');
  assert.equal(publicationProbe.hostname, '127.0.0.1');
}
const { MembershipClient } = require('../electron/membership-client.cjs');
const { createProtectedRelayOperatorActions } = require('../electron/protected-relay-operator-ipc.cjs');
const { createPinnedFixtureFetch } = require('./protected-fixture-fetch.cjs');
const { decodeRelayInvitation } = require('../electron/relay-admission-invitation-wire.cjs');

const operator = managed ? null : new MembershipClient({
  credentials: { async load(key) { return key === 'pawtalk:identity:v2' ? JSON.stringify(input.credentials) : null; } },
  fetcher: createPinnedFixtureFetch(input.origin, input.certPem),
});
if (operator) operator.pinnedMembershipTransport = async () => ({ base: input.origin, fingerprint: input.fingerprint });
const operatorConnection = managed ? null : await operator.openProtectedRuntimeSession(input.serverId, input.cutoverDigest);
let copiedInvite;
const operatorActions = managed ? null : createProtectedRelayOperatorActions({ client: operator, getConnection: () => operatorConnection,
  authorize() {}, copyInvite(code) { copiedInvite = code; } });
const operatorCall = (action, fields = {}) => operatorActions['relay.operator.' + action]({ serverId: input.serverId, ...fields }, {});

async function eventually(work, ready, description, timeout = 60_000) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try { last = await work(); if (ready(last)) return last; } catch (error) { last = error; }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  throw new Error(`${description} timed out: ${last instanceof Error ? last.message : JSON.stringify(last)}`);
}

async function waitForRelayPublication(kind) {
  if (managed) return;
  await eventually(async () => {
    const response = await fetch(new URL(`/${kind}`, publicationProbe), { signal: AbortSignal.timeout(1500) });
    if (!response.ok) throw new Error(`Relay publication probe returned ${response.status}`);
    return response.text();
  }, result => result === 'published', `installed ${kind} Relay publication`);
}

async function readRelayAckCount(senderProfileId) {
  if (managed) return null;
  const url = new URL('/ack-count', publicationProbe);
  url.searchParams.set('sender', senderProfileId);
  const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay acknowledgement probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay acknowledgement count');
  return count;
}

async function readOriginalFetchCount() {
  if (managed) return null;
  const response = await fetch(new URL('/original-count', publicationProbe), { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay original-fetch probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay original-fetch count');
  return count;
}

async function readRelayPreviewCount(deviceId) {
  if (managed) return null;
  const url = new URL('/preview-count', publicationProbe);
  url.searchParams.set('device', deviceId);
  const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
  if (!response.ok) throw new Error(`Relay preview publication probe returned ${response.status}`);
  const count = Number(await response.text());
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('Invalid Relay preview publication count');
  return count;
}

function approveModal(pid, pairing = null, confirmation) {
  if (pairing) {
    assert.ok(['writer', 'joining', 'route'].includes(pairing.role));
    assert.match(pairing.fingerprint, /^[a-f0-9]{64}$/u);
  }
  const pairRole = pairing?.role ?? '';
  const review = input.dm03TextQualification === true && confirmation ? dm03DialogReview(confirmation) : null;
  const reviewFields = review ? [review.title, review.englishTitle, ...review.ids] : [];
  const expectedReview = Buffer.from(JSON.stringify(reviewFields)).toString('base64');
  const pairFingerprint = pairing?.role === 'route' ? pairing.fingerprint : pairing?.fingerprint.match(/.{8}/gu).join(' ') ?? '';
  const command = `
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PawInstalledDialog {
  delegate bool EnumWindow(IntPtr window, IntPtr state);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr state);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
  public static string Title(IntPtr window) {
    var title = new StringBuilder(256);
    GetWindowText(window, title, title.Capacity);
    return title.ToString();
  }
  public static bool StillVisible(IntPtr window) { return IsWindow(window) && IsWindowVisible(window); }
  public static void ClickSecondCustomButton(IntPtr window) {
    // Electron 45.2.1 uses TaskDialogIndirect with custom IDs 100 and 101.
    // The exact two controls and title are checked by the caller first.
    SendMessage(window, 0x466, new IntPtr(101), IntPtr.Zero);
  }
  public static IntPtr Find(int target) {
    IntPtr result = IntPtr.Zero;
    EnumWindows((window, state) => {
      uint process;
      GetWindowThreadProcessId(window, out process);
      var name = new StringBuilder(32);
      GetClassName(window, name, name.Capacity);
      if (process == (uint)target && name.ToString() == "#32770" && IsWindowVisible(window)) {
        result = window; return false;
      }
      return true;
    }, IntPtr.Zero);
    return result;
  }
}
'@
$deadline = [DateTime]::UtcNow.AddSeconds(15)
do {
  $dialog = [PawInstalledDialog]::Find(${pid})
  if ($dialog -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
if ($dialog -eq [IntPtr]::Zero) { throw 'Installed confirmation dialog not found' }
# Electron's TaskDialogIndirect exposes its custom buttons as DirectUI panes,
# with no InvokePattern. Identify the exact two controls before sending its
# documented TDM_CLICK_BUTTON message to the second custom button. The app
# still validates the protected operation before and after confirmation.
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle($dialog)
$found = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
$buttons = @()
for ($i = 0; $i -lt $found.Count; $i++) {
  $button = $found[$i]
  if ($button.Current.ClassName -eq 'CCPushButton' -and
      $button.Current.ControlType -eq [System.Windows.Automation.ControlType]::Pane -and
      $button.Current.IsEnabled) { $buttons += $button }
}
$cancel = @($buttons | Where-Object { $_.Current.Name -in @('Отмена', 'Cancel') })
$approve = @($buttons | Where-Object { $_.Current.Name -notin @('Отмена', 'Cancel') })
$pairRole = '${pairRole}'
$pairFingerprint = '${pairFingerprint}'
$title = [PawInstalledDialog]::Title($dialog)
$pairTitle = if ($pairRole -eq 'writer') { @('Добавить устройство Paw', 'Add a Paw device') }
  elseif ($pairRole -eq 'joining') { @('Подключить профиль Paw', 'Link a Paw profile') }
  elseif ($pairRole -eq 'route') { @('Выбрать Relay для устройства', 'Choose a Relay for this device') } else { @() }
$approveNames = if ($pairRole -eq 'route') { @('Выбрать Relay', 'Choose Relay') } else { @('Код совпадает', 'The code matches') }
$detail = ($found | ForEach-Object { $_.Current.Name }) -join ' '
$pairValid = $pairRole -and $title -in $pairTitle -and
  $approve.Count -eq 1 -and $approve[0].Current.Name -in $approveNames -and
  $detail.Contains($pairFingerprint)
$review = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${expectedReview}')) | ConvertFrom-Json
$reviewValid = $false
if ($review.Count -gt 0 -and $approve.Count -eq 1) {
  $reviewValid = ($title -ceq $review[0] -and $approve[0].Current.Name -ceq 'Подтвердить') -or
    ($title -ceq $review[1] -and $approve[0].Current.Name -ceq 'Confirm')
  for ($i = 2; $i -lt $review.Count; $i++) {
    if (-not $detail.Contains($review[$i])) { $reviewValid = $false }
  }
}
$ordinaryValid = -not $pairRole -and -not $review.Count -and $approve.Count -eq 1 -and
  -not [string]::IsNullOrWhiteSpace($approve[0].Current.Name) -and $title -ceq $approve[0].Current.Name
if ($buttons.Count -ne 2 -or $cancel.Count -ne 1 -or -not ($pairValid -or $ordinaryValid -or $reviewValid)) {
  throw ('Installed confirmation controls ambiguous: ' + (($buttons | ForEach-Object { $_.Current.Name }) -join ', '))
}
[PawInstalledDialog]::ClickSecondCustomButton($dialog)
$deadline = [DateTime]::UtcNow.AddSeconds(3)
do {
  if (-not [PawInstalledDialog]::StillVisible($dialog)) { exit 0 }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
throw ('Installed confirmation dialog remained open after native button click: ' +
  [PawInstalledDialog]::Title($dialog))
`;
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
    { windowsHide: true, encoding: 'utf8', timeout: 20_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `Installed confirmation failed: ${result.stderr}`);
}

function dismissOutcomeNotice(pid, message) {
  if (!message) return;
  const command = `
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class PawInstalledNotice {
  delegate bool EnumWindow(IntPtr window, IntPtr state);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr state);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder name, int capacity);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
  public static string Title(IntPtr window) {
    var title = new StringBuilder(256);
    GetWindowText(window, title, title.Capacity);
    return title.ToString();
  }
  public static bool StillVisible(IntPtr window) { return IsWindow(window) && IsWindowVisible(window); }
  public static void Dismiss(IntPtr window) { SendMessage(window, 0x466, new IntPtr(1), IntPtr.Zero); }
  public static IntPtr Find(int target) {
    IntPtr result = IntPtr.Zero;
    EnumWindows((window, state) => {
      uint process;
      GetWindowThreadProcessId(window, out process);
      var name = new StringBuilder(32);
      GetClassName(window, name, name.Capacity);
      if (process == (uint)target && name.ToString() == "#32770" && IsWindowVisible(window)) {
        result = window; return false;
      }
      return true;
    }, IntPtr.Zero);
    return result;
  }
}
'@
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$expected = @(${JSON.stringify(message.ru)}, ${JSON.stringify(message.en)})
$deadline = [DateTime]::UtcNow.AddSeconds(2)
do {
  $notice = [PawInstalledNotice]::Find(${pid})
  if ($notice -ne [IntPtr]::Zero) { break }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
if ($notice -eq [IntPtr]::Zero) { exit 0 }
$root = [System.Windows.Automation.AutomationElement]::FromHandle($notice)
$found = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,
  [System.Windows.Automation.Condition]::TrueCondition)
$names = @()
$buttons = @()
for ($i = 0; $i -lt $found.Count; $i++) {
  $item = $found[$i]
  if (-not [string]::IsNullOrWhiteSpace($item.Current.Name)) { $names += $item.Current.Name }
  if ($item.Current.ClassName -eq 'CCPushButton' -and
      $item.Current.ControlType -eq [System.Windows.Automation.ControlType]::Pane) { $buttons += $item }
}
if ($buttons.Count -ne 1 -or $buttons[0].Current.Name -notin @('OK', 'ОК') -or
    -not ($names | Where-Object { $_ -cin $expected })) {
  throw ('Unexpected installed notice: ' + [PawInstalledNotice]::Title($notice) +
    '; controls: ' + ($names -join ', '))
}
[PawInstalledNotice]::Dismiss($notice)
$deadline = [DateTime]::UtcNow.AddSeconds(3)
do {
  if (-not [PawInstalledNotice]::StillVisible($notice)) { exit 0 }
  Start-Sleep -Milliseconds 100
} while ([DateTime]::UtcNow -lt $deadline)
throw 'Installed success notice remained open after native OK click'
`;
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', command],
    { windowsHide: true, encoding: 'utf8', timeout: 10_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `Installed success notice failed: ${result.stderr}`);
}

const outcomeNotices = {
  friendsRelayInvitationApply: {
    admitted: { ru: 'Допуск к Relay получен.', en: 'Relay access granted.' },
    'roster-pending': { ru: 'Допуск к Relay получен. Актуальность реестра устройств пока не подтверждена.',
      en: 'Relay access granted. The current device roster still needs confirmation.' },
  },
  applyFriendsRelayChoice: { selected: { ru: 'Выбор Relay сохранён.', en: 'Relay choice saved.' } },
  queueFriendsFirstContact: { queued: { ru: 'Запрос в друзья добавлен в очередь.', en: 'Friend request queued.' } },
};

const clients = [];
const InstalledClient = installedFriendsClient({ input, clients, eventually, approveModal, dismissOutcomeNotice, outcomeNotices });

async function availableTemporaryRoomPort() {
  for (let attempt = 0; attempt < 8; attempt++) {
    const port = 44000 + Math.floor(Math.random() * 11000);
    const sockets = [];
    let datagram;
    try {
      for (const offset of [0, 1, 3]) {
        const socket = createServer();
        sockets.push(socket);
        await new Promise((resolve, reject) => {
          socket.once('error', reject);
          socket.listen(port + offset, '0.0.0.0', resolve);
        });
      }
      datagram = createSocket('udp4');
      await new Promise((resolve, reject) => {
        datagram.once('error', reject);
        datagram.bind(port + 2, '0.0.0.0', resolve);
      });
      return port;
    } catch { /* A temporary room must use an unused port set. */ }
    finally { try { datagram?.close(); } catch {} await Promise.all(sockets.map(socket => new Promise(resolve => {
      if (socket.listening) socket.close(resolve);
      else resolve();
    }))); }
  }
  throw new Error('DM03_TEMPORARY_ROOM_PORT_UNAVAILABLE');
}

async function qualifyTemporaryOriginalFriendship(source, sibling, sourceDeviceId, siblingDeviceId, peerId) {
  const member = async (client, action, fields) => {
    const result = await client.call('membership', action, fields);
    assert.ok(result && !result.error, `Temporary Community ${action} unavailable: ${JSON.stringify(result?.error)}`);
    return result.value;
  };
  const room = await source.call('startHost', { port: await availableTemporaryRoomPort(),
    name: 'Installed own-device friendship transfer', protocol: 3, temporaryRelay: true });
  try {
    assert.equal(room?.running, true);
    assert.match(room.serverId ?? '', /^[a-f0-9]{32}$/u);
    assert.equal(room.relayStorage, 'volatile', 'temporary room Relay did not start');
    await member(source, 'connect', { serverId: room.serverId });
    const invitation = await member(source, 'invite', { serverId: room.serverId, kind: 'single' });
    assert.match(invitation, /^pawtalk:\/\//u);
    const localInvitation = new URL(room.localAddress);
    localInvitation.hash = new URL(invitation).hash;
    await member(sibling, 'join', { address: localInvitation.toString(),
      nickname: 'Linked device', deviceLabel: 'Installed sibling' });
    for (const client of [source, sibling]) {
      const preview = await eventually(() => client.call('friendsRelayLocalEnrollmentPreview', room.serverId),
        page => page?.status === 'ready', 'temporary room local Relay enrollment', 60_000);
      const applied = await client.callWithConfirmation('friendsRelayLocalEnrollmentApply', preview.token);
      assert.ok(['admitted', 'already-admitted'].includes(applied?.status),
        `Temporary room local Relay admission unavailable: ${JSON.stringify(applied)}`);
    }
    const first = await source.callWithConfirmation('changeTemporaryFriendsOwnDeviceSync',
      room.serverId, siblingDeviceId, 'approve-friendship');
    assert.ok(['waiting', 'approved'].includes(first?.status));
    const second = await sibling.callWithConfirmation('changeTemporaryFriendsOwnDeviceSync',
      room.serverId, sourceDeviceId, 'approve-friendship');
    assert.ok(['waiting', 'approved'].includes(second?.status));
    await eventually(async () => {
      const states = await Promise.all([source, sibling].map(client =>
        client.call('listTemporaryFriendsOwnDeviceSync', room.serverId)));
      return states.every(state => state?.status === 'ready' && state.devices?.some(device =>
        device.status === 'approved' && device.category === 'friendship'));
    }, Boolean, 'bilateral temporary friendship consent', 90_000);
    await eventually(() => sibling.call('listTemporaryFriendsRelationships', room.serverId),
      page => page?.status === 'ready' && page.contacts?.some(contact =>
        contact.peerId === peerId && contact.sourceDeviceId === sourceDeviceId),
      'original signed friendship offered through temporary room', 90_000);
    await eventually(() => sibling.callWithConfirmation('approveTemporaryFriendsRelationship',
      room.serverId, sourceDeviceId, peerId),
    result => result?.status === 'installed', 'original signed friendship installation', 90_000);
    await eventually(() => sibling.call('getFriendsRelationship', peerId),
      relation => relation?.status === 'ready' && relation.relationship === 'friends',
      'installed sibling original friendship', 60_000);
  } finally {
    await source.call('stopHost');
  }
}

async function qualifyLinkedSibling(sampleText, sampleMessageId) {
  if (!input.dm03SiblingProfile) return null;
  // The new device starts with its own empty protected store. The installed
  // pairing UI must establish a common Friends root without copying keys.
  const sibling = new InstalledClient(input.dm03SiblingProfile);
  clients.push(sibling);
  await sibling.start({ allowMissingIdentity: true });
  const source = clients[0];
  const invitation = await source.call('linkFriendsDevice', 'issue', source.identity.profileId);
  assert.equal(invitation?.status, 'invitation');
  const response = await sibling.call('linkFriendsDevice', 'respond', invitation.code);
  assert.equal(response?.status, 'response');
  assert.match(response.fingerprint, /^[a-f0-9]{64}$/u);
  const approved = await source.callDeviceLinkWithConfirmation('approve',
    [source.identity.profileId, invitation.code, response.code], response.fingerprint);
  assert.equal(approved?.status, 'approved');
  const linked = await sibling.callDeviceLinkWithConfirmation('adopt', [approved.code], response.fingerprint);
  assert.deepEqual(linked, { status: 'linked', profileId: source.identity.profileId });
  sibling.identity = await sibling.call('getFriendsIdentity');
  assert.equal(sibling.identity?.profileId, source.identity.profileId);
  const primary = await source.call('listFriendsOwnDevices', source.identity.profileId);
  const joined = await sibling.call('listFriendsOwnDevices', source.identity.profileId);
  assert.equal(primary?.status, 'ready');
  assert.equal(joined?.status, 'ready');
  assert.equal(primary.rosterHead, joined.rosterHead, 'installed devices disagree on the signed roster head');
  const firstDeviceId = primary.devices.find(device => device.current)?.deviceId;
  const siblingDeviceId = joined.devices.find(device => device.current)?.deviceId;
  assert.match(firstDeviceId ?? '', /^[a-f0-9]{64}$/u);
  assert.match(siblingDeviceId ?? '', /^[a-f0-9]{64}$/u);
  assert.notEqual(firstDeviceId, siblingDeviceId, 'installed sibling reused the first device identity');
  const publication = await source.call('publishFriendsOwnRoster', source.identity.profileId, primary.rosterHead);
  assert.equal(publication?.status, 'checked', `Linked signed roster was not published: ${JSON.stringify(publication)}`);
  if (input.dm03TextQualification === true) {
    assert.ok(publication.accepted > 0 && publication.quarantined === 0,
      'The permanent Relay has not accepted the linked roster');
    await qualifyTemporaryOriginalFriendship(source, sibling, firstDeviceId, siblingDeviceId,
      clients[1].identity.profileId);
  }
  let invitationForSibling;
  if (managed && input.dm03TextQualification === true) {
    writeFileSync(path.join(input.barrierDir, 'dm03-roster-linked'),
      JSON.stringify({ profileId: source.identity.profileId, rosterHead: primary.rosterHead,
        firstDeviceId, siblingDeviceId }), { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'dm03-sibling-invitation')),
      Boolean, 'separate managed sibling invitation', 600_000);
    invitationForSibling = readFileSync(path.join(input.barrierDir, 'dm03-sibling-invitation'), 'utf8');
    const carrier = decodeRelayInvitation(invitationForSibling);
    assert.equal(carrier?.profileId, source.identity.profileId);
    assert.equal(carrier?.relayId, input.relayId);
    assert.equal(carrier?.generationId, input.generationId);
    assert.equal(carrier?.origin, input.origin);
    assert.equal(carrier?.tlsFingerprint, input.fingerprint);
  } else {
    invitationForSibling = await issueAdmission(source.identity.profileId);
  }
  const admissionPreview = await sibling.call('friendsRelayInvitationPreview', invitationForSibling);
  assert.equal(admissionPreview?.status, 'ready');
  const admitted = await sibling.callWithConfirmation('friendsRelayInvitationApply', admissionPreview.token);
  assert.equal(admitted?.status, 'admitted', `Linked sibling did not receive its own Relay grant: ${JSON.stringify(admitted)}`);
  for (const [client, peerDeviceId] of [[source, siblingDeviceId], [sibling, firstDeviceId]]) {
    const page = await eventually(() => client.call('listFriendsOwnDeviceRelays',
      source.identity.profileId, peerDeviceId, primary.rosterHead, null),
    value => value?.status === 'ready' && value.choices.some(item => item.route.relayId === input.relayId &&
      item.route.generationId === input.generationId && item.route.tlsFingerprint === input.fingerprint),
    'installed sibling admitted Relay choice');
    const choice = page.choices.find(item => item.route.relayId === input.relayId &&
      item.route.generationId === input.generationId && item.route.tlsFingerprint === input.fingerprint);
    assert.equal((await client.chooseOwnDeviceRelay(choice.token, choice.route))?.status, 'selected');
  }
  const evidence = { profileId: source.identity.profileId, rosterHead: primary.rosterHead,
    firstDeviceId, siblingDeviceId };
  console.log(JSON.stringify({ result: 'FRIENDS_INSTALLED_SIBLING_ROUTE_PASS', ...evidence }));
  if (input.dm03TextQualification === true) {
    const peerId = clients[1].identity.profileId;
    // A linked roster and two transport grants never establish friendship on
    // the new SQLCipher profile. Require the original signed episode first.
    const siblingFriendship = await sibling.call('getFriendsRelationship', peerId);
    if (siblingFriendship?.status !== 'ready' || siblingFriendship.relationship !== 'friends') {
      writeFileSync(path.join(input.barrierDir, 'dm03-friendship-proof-missing'),
        JSON.stringify({ status: siblingFriendship?.status ?? 'absent' }), { flag: 'wx' });
      throw new Error('DM03_ORIGINAL_FRIENDSHIP_PROOF_MISSING_ON_SIBLING');
    }
    const before = await sibling.call('openFriendsConversation', peerId);
    assert.equal(before?.status, 'ready');
    assert.ok(!before.items.some(item => item.messageId === sampleMessageId || item.text === sampleText),
      'temporary friendship authorization already imported the text sample');
    writeFileSync(path.join(input.barrierDir, 'dm03-roster-ready'), JSON.stringify(evidence), { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'dm03-transport-review.json')),
      Boolean, 'Manager exact-pair transport review', 600_000);
    const review = JSON.parse(readFileSync(path.join(input.barrierDir, 'dm03-transport-review.json'), 'utf8'));
    assert.equal(typeof review.reviewText, 'string');
    const votes = [];
    for (const [client, other] of [[source, siblingDeviceId], [sibling, firstDeviceId]]) {
      const signed = await client.callWithConfirmation('signPersistentOwnDeviceTransportVote',
        source.identity.profileId, other, primary.rosterHead, review.reviewText);
      assert.equal(signed?.status, 'signed', 'installed exact transport vote unavailable');
      votes.push(signed.code);
    }
    writeFileSync(path.join(input.barrierDir, 'dm03-transport-votes.json'),
      JSON.stringify({ votes }), { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-dm03-transport')),
      Boolean, 'Manager issued exact own-device pair', 600_000);
    const first = await eventually(() => source.callWithConfirmation('signPersistentOwnDeviceContentVote',
      source.identity.profileId, siblingDeviceId, primary.rosterHead, peerId, 'text-history', null),
    value => value?.status === 'signed', 'installed source content transport', 90_000);
    assert.equal(first?.status, 'signed');
    const second = await eventually(() => sibling.callWithConfirmation('signPersistentOwnDeviceContentVote',
      source.identity.profileId, firstDeviceId, primary.rosterHead, peerId, 'text-history', first.code),
    value => value?.status === 'signed', 'installed sibling content transport', 90_000);
    assert.equal(second?.status, 'signed');
    assert.equal(second.approvalDigest, first.approvalDigest);
    for (const [client, other] of [[source, siblingDeviceId], [sibling, firstDeviceId]]) {
      await eventually(() => client.call('checkPersistentOwnTextConsent',
        source.identity.profileId, other, primary.rosterHead, peerId),
      result => result?.status === 'ready' && result.approvalDigest === first.approvalDigest,
      'both installed content votes', 180_000);
    }
    assert.equal((await sibling.callWithConfirmation('queuePersistentOwnTextTransfer',
      source.identity.profileId, firstDeviceId, primary.rosterHead, peerId,
      first.approvalDigest, 'recipient'))?.status, 'queued');
    assert.equal((await source.callWithConfirmation('queuePersistentOwnTextTransfer',
      source.identity.profileId, siblingDeviceId, primary.rosterHead, peerId,
      first.approvalDigest, 'sender'))?.status, 'queued');
    const hasImportedSample = page => page?.status === 'ready' && page.items?.filter(item =>
      item.messageId === sampleMessageId && item.text === sampleText).length === 1;
    await eventually(async () => {
      await source.call('resumeFriendsConversation');
      await sibling.call('resumeFriendsConversation');
      return sibling.call('openFriendsConversation', peerId);
    }, hasImportedSample,
    'installed protected own-device text transfer', 240_000);
    await sibling.close();
    await sibling.start();
    const reopened = await sibling.call('openFriendsConversation', peerId);
    assert.ok(hasImportedSample(reopened),
      'own-device text import was lost after SQLCipher reopen');
    evidence.textTransferQualified = true;
    evidence.approvalDigest = first.approvalDigest;
    console.log(JSON.stringify({ result: 'FRIENDS_INSTALLED_DM03_TEXT_PASS',
      approvalDigest: first.approvalDigest, profileId: source.identity.profileId,
      sourceDeviceId: firstDeviceId, siblingDeviceId }));
  }
  return evidence;
}

async function issueAdmission(profileId) {
  if (managed) {
    const matches = input.invitations.filter(text => decodeRelayInvitation(text)?.profileId === profileId);
    assert.equal(matches.length, 1, 'Managed Relay must issue one exact-profile invitation');
    const carrier = decodeRelayInvitation(matches[0]);
    assert.equal(carrier.relayId, input.relayId);
    assert.equal(carrier.generationId, input.generationId);
    assert.equal(carrier.origin, input.origin);
    assert.equal(carrier.tlsFingerprint, input.fingerprint);
    return matches[0];
  }
  copiedInvite = undefined;
  const current = await operatorCall('invites.list');
  const review = await operatorCall('invites.preview', { pageId: current.pageId, kind: 'create', profileId,
    expiresAtMs: Date.now() + 5 * 60_000, grantExpiresAtMs: Date.now() + 30 * 60_000 });
  assert.equal((await operatorCall('invites.commit', { previewId: review.previewId })).kind, 'create');
  const carrier = decodeRelayInvitation(copiedInvite);
  assert.equal(carrier?.profileId, profileId);
  assert.equal(carrier?.origin, input.origin);
  assert.equal(carrier?.tlsFingerprint, input.fingerprint);
  return copiedInvite;
}

clients.push(...input.profiles.map(profile => new InstalledClient(profile)));
try {
  await clients[0].start();
  await clients[1].start();
  assert.notEqual(clients[0].identity.profileId, clients[1].identity.profileId);
  // The qualified v5 profile exposes B38; the ordinary production profile
  // reports unavailable. Neither may display a Community card without a
  // trusted Host bundle and two current Community memberships.
  for (const [index, client] of clients.entries()) {
    const peerId = clients[1 - index].identity.profileId;
    assert.deepEqual(await client.call('readFriendsCommonCommunityAvailability'),
      { status: communityAvailability }, 'Installed B38 capability differs from the verified build profile');
    if (communityAvailability === 'ready') {
      assert.deepEqual(await client.call('activateFriendsCommonCommunity', peerId, '{}'),
        { status: 'unavailable' }, 'Malformed Host bundle opened installed Community disclosure');
      assert.deepEqual(await client.call('readFriendsCommonCommunityCard', peerId, '{}'),
        { status: 'unavailable' }, 'Installed Community card appeared without a Host proof');
    }
  }
  if (managed) {
    for (const [index, client] of clients.entries()) {
      const joined = await client.evaluate(`window.desktop.membership('join', ${JSON.stringify({
        address: input.communityInvitations[index], nickname: `B38 QA ${index + 1}`,
        deviceLabel: `B38 QA Windows ${index + 1}` })})`);
      verifyInstalledCommunityJoin(joined, input.communityServerId);
      writeFileSync(path.join(input.barrierDir, `community-joined-${index + 1}`), 'joined', { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-community-${index + 1}`)),
        Boolean, `managed Relay reopen after Community join ${index + 1}`, 270_000);
    }
  }
  for (const [index, client] of clients.entries()) {
    const invitation = await issueAdmission(client.identity.profileId);
    const preview = await client.call('friendsRelayInvitationPreview', invitation);
    assert.equal(preview.status, 'ready', `installed invitation preview: ${JSON.stringify(preview)}`);
    const traceStart = client.stderr.length;
    let applied = await client.callWithConfirmation('friendsRelayInvitationApply', preview.token);
    if (managed && applied.status === 'unavailable' &&
        client.stderr.slice(traceStart).includes('FRIENDS_STOCK_QA_ADMISSION http-503 STATE')) {
      // A complete 503 from this pinned invitation endpoint is a definite
      // pre-commit rejection. The Manager verifies the disposable invitation
      // ledger before permitting one fresh preview and explicit confirmation.
      writeFileSync(path.join(input.barrierDir, `admission-rejected-${index + 1}`), 'http-503', { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-rejected-${index + 1}`)), Boolean,
        `managed Relay reopen after definite admission rejection ${index + 1}`, 270_000);
      const retry = await client.call('friendsRelayInvitationPreview', invitation);
      assert.equal(retry.status, 'ready', `installed invitation retry preview: ${JSON.stringify(retry)}`);
      applied = await client.callWithConfirmation('friendsRelayInvitationApply', retry.token);
    }
    const admissionTrace = client.stderr.split(/\r?\n/u)
      .filter(line => line.includes('FRIENDS_STOCK_QA_ADMISSION')).slice(-8).map(line => line.slice(-160));
    assert.ok(applied.status === 'admitted' || managed && applied.status === 'roster-pending',
      `installed invitation apply: ${JSON.stringify(applied)}; stages=${JSON.stringify(admissionTrace)}`);
    if (managed) {
      // The grant is durable even when roster publication cannot cross the
      // immediate Host transition. Confirm the next C before retrying only
      // the exact signed roster, never the invitation redemption.
      writeFileSync(path.join(input.barrierDir, `grant-committed-${index + 1}`), applied.status, { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-${index + 1}`)), Boolean,
        `managed Relay reopen after admission ${index + 1}`, 270_000);
      if (applied.status === 'roster-pending') {
        const roster = await client.call('listFriendsOwnDevices', client.identity.profileId);
        assert.equal(roster.status, 'ready', `installed roster after durable admission: ${JSON.stringify(roster)}`);
        const publication = await client.call('publishFriendsOwnRoster', client.identity.profileId, roster.rosterHead);
        assert.ok(publication.status === 'checked' && publication.accepted > 0 && publication.pending === 0 &&
          publication.quarantined === 0,
        `installed roster publication after managed reopen: ${JSON.stringify(publication)}`);
        writeFileSync(path.join(input.barrierDir, `roster-committed-${index + 1}`), 'checked', { flag: 'wx' });
        await eventually(() => existsSync(path.join(input.barrierDir, `continue-roster-${index + 1}`)), Boolean,
          `managed Relay reopen after roster ${index + 1}`, 120_000);
      }
    }
  }
  const receiver = clients[1], sender = clients[0];
  const routes = await receiver.call('listFriendsOwnInviteRoutes', receiver.identity.profileId, null);
  assert.equal(routes.status, 'ready', `own invite routes: ${JSON.stringify(routes)}`);
  const selected = routes.routes.find(item => item.route?.relayId === input.relayId);
  assert.ok(selected, `new Relay route absent from installed own invites: ${JSON.stringify(routes)}`);
  const listed = await receiver.call('listFriendsOwnInvites', selected.token, null);
  assert.equal(listed.status, 'ready');
  let ownInvite = await receiver.call('issueFriendsOwnInvite', selected.token);
  // A managed Host may close the prior OPEN after an independent authority
  // advance. This observation is before the code-issue request is handed off:
  // no remote outcome needs guessing, and the protected local reservation was
  // removed by the ordinary Client. Let the Host prove a newer OPEN first.
  if (managed && ownInvite.status === 'unavailable' &&
      receiver.stderr.match(/FRIENDS_STOCK_QA_OWN_INVITE[^\r\n]*/gu)?.at(-1) ===
        'FRIENDS_STOCK_QA_OWN_INVITE mailbox-open DM_RELAY_MAILBOX_PROTOCOL') {
    writeFileSync(path.join(input.barrierDir, 'friend-code-prehandoff-rejected'), 'mailbox-open', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-friend-code-prehandoff')), Boolean,
      'managed Relay reopen before friend code retry', 270_000);
    const refreshed = await receiver.call('listFriendsOwnInvites', selected.token, null);
    assert.equal(refreshed.status, 'ready', 'own invite list after pre-handoff rejection');
    ownInvite = await receiver.call('issueFriendsOwnInvite', selected.token);
  }
  assert.equal(ownInvite.status, 'issued', `own invite issue: ${JSON.stringify(ownInvite)}; ` +
    `QA phase: ${receiver.stderr.match(/FRIENDS_STOCK_QA_OWN_INVITE[^\r\n]*/gu)?.at(-1) ?? 'not recorded'}`);
  assert.ok(ownInvite.cardText && ownInvite.friendCode);
  if (managed) assert.ok(ownInvite.expiresAtMs - Date.now() >= 5 * 60_000,
    'Installed Friends card must remain valid across bounded Host transitions');
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'friend-code-committed'), 'issued', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-friend-code')), Boolean,
      'managed Relay reopen after friend code', 120_000);
    // Keep the recipient in the foreground while its normal first-contact
    // receiver publishes a usable prekey pair. The Manager checks the actual
    // Relay ledger before releasing the sender's first-contact path.
    const resumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    writeFileSync(path.join(input.barrierDir, 'recipient-prekeys-started'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-recipient-prekeys')), Boolean,
      'managed Relay recipient prekey readiness', 270_000);
  }
  const choices = await sender.call('previewFriendsRelayChoices', ownInvite.cardText);
  assert.equal(choices.status, 'ready', `first-contact Relay choices: ${JSON.stringify(choices)}`);
  const choice = choices.choices.find(item => item.route?.relayId === input.relayId);
  assert.ok(choice, `installed Client did not offer the admitted Relay: ${JSON.stringify(choices)}`);
  const selectedRoute = await sender.callWithConfirmation('applyFriendsRelayChoice', choice.token);
  assert.equal(selectedRoute.status, 'selected', `first-contact Relay selection: ${JSON.stringify(selectedRoute)}`);
  const request = await sender.call('previewFriendsFirstContact', ownInvite.cardText, ownInvite.friendCode);
  assert.equal(request.status, 'ready', `first contact preview: ${JSON.stringify(request)}`);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-previewed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-preview')), Boolean,
      'managed Relay open before first-contact submission', 270_000);
  }
  let queued = await sender.callWithConfirmation('queueFriendsFirstContact', request.token);
  // A managed Relay can drain between the read-only OPEN check and the first
  // transport handoff. This exact local refusal has neither a remote attempt
  // nor a saved outbox row. Model a fresh explicit user retry after Manager
  // has proved the current OPEN; never retry an ambiguous handoff.
  if (managed && queued.status === 'unavailable' &&
      sender.stderr.match(/FRIENDS_STOCK_QA_FIRST_CONTACT[^\r\n]*/gu)?.at(-1) ===
        'FRIENDS_STOCK_QA_FIRST_CONTACT target-admission/local unavailable') {
    const beforeRetry = await sender.call('listFriendsRequests', null);
    assert.equal(beforeRetry.status, 'ready');
    assert.deepEqual(beforeRetry.rows, [], 'local first-contact refusal retained an outgoing request');
    writeFileSync(path.join(input.barrierDir, 'request-local-unavailable'), 'pre-handoff', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-local-unavailable')), Boolean,
      'managed Relay reopen before explicit first-contact retry', 270_000);
    const renewed = await sender.call('previewFriendsFirstContact', ownInvite.cardText, ownInvite.friendCode);
    assert.equal(renewed.status, 'ready', `first-contact retry preview: ${JSON.stringify(renewed)}`);
    queued = await sender.callWithConfirmation('queueFriendsFirstContact', renewed.token);
  }
  if (queued.status !== 'queued') {
    const outgoing = await sender.call('listFriendsRequests', null).catch(error => ({ error: error.message }));
    throw new Error(`first contact queue: ${JSON.stringify(queued)}; outgoing: ${JSON.stringify(outgoing)}; ` +
      `QA phase: ${sender.stderr.match(/FRIENDS_STOCK_QA_FIRST_CONTACT[^\r\n]*/gu)?.at(-1) ?? 'not recorded'}`);
  }
  assert.ok(!['locked', 'unavailable'].includes((await sender.call('resumeFriendsConversation')).status));
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-queued'), 'queued', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-publication')), Boolean,
      'managed Relay request publication after Host reopen', 330_000);
  } else await waitForRelayPublication('request');
  let incoming;
  try {
    incoming = await eventually(() => receiver.call('listFriendsRequests', null), page =>
      page?.status === 'ready' && page.rows?.some(row => row.peerId === sender.identity.profileId && row.direction === 'incoming'),
    'installed incoming friend request', 90_000);
  } catch (error) {
    const resumed = await receiver.call('resumeFriendsConversation').catch(failure => ({ error: failure.message }));
    throw new Error(`${error.message}; ${JSON.stringify({ resumed, receiverPhase: receiver.phase,
      receiverAlive: receiver.child?.exitCode === null && receiver.child?.signalCode === null,
      inboxStages: receiver.stderr.match(/FRIENDS_STOCK_QA_REQUEST_INBOX [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-16) ?? [] })}`);
  }
  const row = incoming.rows.find(item => item.peerId === sender.identity.profileId && item.direction === 'incoming');
  assert.match(row.actionToken ?? '', /^[a-f0-9]{32}$/u);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'request-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-request-received')), Boolean,
      'managed Relay reopen before friendship acceptance', 270_000);
  }
  let accepted = await receiver.call('resolveFriendsRequest', sender.identity.profileId, row.actionToken, 'accept');
  if (managed && accepted.status === 'unavailable') {
    // The local pair transition and encrypted resolution outbox share one
    // transaction. A still-pending row proves this attempt did not stage a
    // resolution. Wait for a new Host OPEN before one fresh user action.
    const pending = await receiver.call('listFriendsRequests', null);
    const unchanged = pending.status === 'ready' && pending.rows.filter(item =>
      item.peerId === sender.identity.profileId && item.direction === 'incoming');
    assert.equal(unchanged?.length, 1, 'Uncertain friendship acceptance must not be retried');
    writeFileSync(path.join(input.barrierDir, 'resolution-local-unavailable'), 'pre-stage', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-resolution-local-unavailable')), Boolean,
      'managed Relay reopen before explicit friendship acceptance retry', 270_000);
    const refreshed = await receiver.call('listFriendsRequests', null);
    const exact = refreshed.status === 'ready' && refreshed.rows.filter(item =>
      item.peerId === sender.identity.profileId && item.direction === 'incoming');
    assert.equal(exact?.length, 1, 'Friendship acceptance changed during Host transition');
    accepted = await receiver.call('resolveFriendsRequest', sender.identity.profileId, exact[0].actionToken, 'accept');
  }
  assert.equal(accepted.status, 'queued', `friendship acceptance: ${JSON.stringify(accepted)}`);
  assert.ok(!['locked', 'unavailable'].includes((await receiver.call('resumeFriendsConversation')).status));
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'resolution-queued'), 'queued', { flag: 'wx' });
    try {
      await eventually(async () => {
        if (existsSync(path.join(input.barrierDir, 'continue-resolution-publication'))) return true;
        // The exact accepted event is already protected in the outbox. Keep
        // its publisher eligible while Host advances F/C, without repeating
        // the user's acceptance or creating another resolution packet.
        await receiver.focus('publish accepted friendship');
        await receiver.call('resumeFriendsConversation');
        await new Promise(resolve => setTimeout(resolve, 35_000));
        return existsSync(path.join(input.barrierDir, 'continue-resolution-publication'));
      }, Boolean, 'managed Relay resolution publication after Host reopen', 330_000);
    } catch (error) {
      const current = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
      const diagnostics = current?.draftToken
        ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, current.draftToken)
          .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
      const resolutionStatus = path.join(receiver.profile, 'friends-resolution-status.qa');
      const savedStages = existsSync(resolutionStatus) ? readFileSync(resolutionStatus, 'ascii').slice(0, 4096).trim().split('\n') : [];
      const resolutionStages = savedStages.length <= 24 && savedStages.every(row =>
        /^[0-9]{13} [a-z0-9-]{1,32} [A-Za-z0-9_-]{1,64}$/u.test(row)) ? savedStages : ['invalid-qa-status'];
      throw new Error(`${error.message}; receiver diagnostics: ${JSON.stringify(diagnostics)}; ` +
        `resolution worker: ${JSON.stringify(resolutionStages)}`, { cause: error });
    }
  } else await waitForRelayPublication('resolution');
  // The receiving Client last held foreground during acceptance. Explicitly
  // resume the sender after Host confirms the new OPEN so its protected
  // response receiver can fetch the already-published resolution.
  assert.ok(!['locked', 'unavailable'].includes((await sender.call('resumeFriendsConversation')).status));
  try {
    await eventually(() => sender.call('getFriendsRelationship', receiver.identity.profileId),
      item => item?.status === 'ready' && item.relationship === 'friends',
      'sender accepted friendship', 90_000);
  } catch (error) {
    const [outgoing, receiverRelation] = await Promise.all([
      sender.call('listFriendsRequests', null).catch(() => null),
      receiver.call('getFriendsRelationship', sender.identity.profileId).catch(() => null),
    ]);
    throw new Error(`${error.message}; ${JSON.stringify({
      outgoingStatus: outgoing?.status ?? null,
      outgoingStates: outgoing?.rows?.map(row => ({ direction: row.direction, status: row.status })) ?? null,
      receiverRelation: receiverRelation?.relationship ?? receiverRelation?.status ?? null,
      senderPhase: sender.phase, receiverPhase: receiver.phase,
      resolutionStages: sender.stderr.match(/FRIENDS_STOCK_QA_RESOLUTION [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-24) ?? [],
    })}`);
  }
  const open = await eventually(() => sender.call('openFriendsConversation', receiver.identity.profileId),
    page => page?.status === 'ready' && Boolean(page.sendToken) && Boolean(page.deliveryToken),
  'sendable installed conversation', 60_000);
  const acknowledgedBeforeText = managed ? null : await readRelayAckCount(sender.identity.profileId);
  const message = 'Stock installed Relay E2E ' + Date.now().toString(36);
  let sent = await sender.call('sendFriendsConversation', receiver.identity.profileId, message, open.sendToken);
  if (sent.status === 'invalid-request') {
    // A foreground UI refresh can replace the one-use send token between
    // separate installed IPC calls. This refusal occurs before staging any
    // ciphertext or outbox intent. Refresh the scope and make one explicit
    // attempt while the same installed window holds focus.
    await sender.focus('refresh installed send scope');
    sent = await sender.evaluate(`(async () => {
      const peerId = ${JSON.stringify(receiver.identity.profileId)};
      const page = await window.desktop.openFriendsConversation(peerId);
      if (page?.status !== 'ready' || !page.sendToken) return { status: 'unavailable' };
      return window.desktop.sendFriendsConversation(peerId, ${JSON.stringify(message)}, page.sendToken);
    })()`);
  }
  assert.ok(['queued', 'recovered'].includes(sent.status), `installed send: ${JSON.stringify(sent)}`);
  let deliveryToken = open.deliveryToken;
  async function readCurrentDeliveryStatus() {
    let reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId, deliveryToken, [sent.messageId]);
    if (reply?.status !== 'invalid-request') return reply;
    // Bringing the other installed window forward can make the renderer
    // resume its conversation and replace this short-lived read token.
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId);
    assert.equal(current.status, 'ready', `reopen installed delivery scope: ${JSON.stringify(current)}`);
    assert.ok(current.deliveryToken, 'reopened installed conversation has no delivery token');
    deliveryToken = current.deliveryToken;
    reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId, deliveryToken, [sent.messageId]);
    return reply;
  }
  if (!managed) {
    // Exercise one foreground handoff before Relay acceptance. Let the
    // recipient finish any consent work, then restore the sender's protected
    // publisher. Repeatedly switching windows during one HTTPS handoff would
    // revoke its lease and test focus churn instead of message delivery.
    const receiverResumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(receiverResumed.status));
    await new Promise(resolve => setTimeout(resolve, 35_000));
    const senderResumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
    const retained = await readCurrentDeliveryStatus();
    assert.equal(retained?.status, 'ready', 'outgoing text must remain readable after foreground handoff');
    assert.ok(retained.items?.some(item => item.messageId === sent.messageId &&
      ['queued', 'delivery-uncertain', 'relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus)),
    'foreground handoff lost the exact staged outgoing text');
  }
  try {
    let nextReceiverWake = 0;
    const published = reply => reply?.status === 'ready' && reply.items?.some(item => item.messageId === sent.messageId &&
      ['relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus));
    // Keep the sender in the foreground until Relay publication is durable.
    // The receiving installed window cannot fetch and ACK this message until
    // its own foreground interval begins below.
    await eventually(async () => {
      const current = await readCurrentDeliveryStatus();
      if (published(current)) return current;
      // Both installed profiles share one Windows desktop. Foreground loss
      // suspends protected work. A managed consent retry can wait up to 30 s,
      // so each side needs an uninterrupted foreground interval to finish it.
      if (managed && Date.now() >= nextReceiverWake) {
        const resumed = await receiver.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(resumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        const senderResumed = await sender.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        nextReceiverWake = Date.now() + 5_000;
      }
      return readCurrentDeliveryStatus();
    },
      published, 'installed text Relay publication', managed ? 300_000 : 120_000);
  } catch (error) {
    const currentOpen = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const latestStatus = currentOpen?.deliveryToken
      ? await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
        currentOpen.deliveryToken, [sent.messageId]).catch(() => null) : null;
    const relayAckCount = await readRelayAckCount(sender.identity.profileId).catch(() => null);
    const diagnostics = currentOpen?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, currentOpen.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    const receiverOpen = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const receiverDiagnostics = receiverOpen?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, receiverOpen.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    const textStages = sender.stderr.match(/FRIENDS_STOCK_QA_TEXT [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-32) ?? [];
    throw new Error(`${error.message}; ${JSON.stringify({ latestStatus, relayAckCount, diagnostics, receiverDiagnostics,
      textStages,
      senderPhase: sender.phase, receiverPhase: receiver.phase })}`);
  }
  try {
    let nextReceiverWake = 0;
    await eventually(async () => {
      if (managed && Date.now() >= nextReceiverWake) {
        // Publication may finish while the sender owns the only native
        // foreground. Give the receiver's protected inbox a full interval
        // before asking whether the authenticated message was committed.
        const resumed = await receiver.call('resumeFriendsConversation');
        assert.ok(!['locked', 'unavailable'].includes(resumed.status));
        await new Promise(resolve => setTimeout(resolve, 35_000));
        nextReceiverWake = Date.now() + 5_000;
      }
      return receiver.call('openFriendsConversation', sender.identity.profileId);
    }, page => page?.status === 'ready' && page.items?.some(item => item.text === message),
    'received authenticated text', managed ? 180_000 : 90_000);
  } catch (error) {
    const senderOpen = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const senderDiagnostics = senderOpen?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, senderOpen.draftToken).catch(() => null) : null;
    const receiverOpen = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const receiverDiagnostics = receiverOpen?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, receiverOpen.draftToken).catch(() => null) : null;
    throw new Error(`${error.message}; ${JSON.stringify({ senderDiagnostics, receiverDiagnostics,
      relayAckCount: await readRelayAckCount(sender.identity.profileId).catch(() => null),
      senderPhase: sender.phase, receiverPhase: receiver.phase })}`);
  }
  if (!managed) {
    await eventually(() => readRelayAckCount(sender.identity.profileId), count => count > acknowledgedBeforeText,
      'installed text transport acknowledgement', 60_000);
  } else {
    writeFileSync(path.join(input.barrierDir, 'text-committed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-text-receipt')), Boolean,
      'managed Relay reopen before device receipt', 120_000);
  }
  let nextReceiptReceiverWake = 0;
  const receiptDelivered = reply => reply?.status === 'ready' && reply.items?.some(item => item.messageId === sent.messageId &&
    ['device-delivered', 'read'].includes(item.deliveryStatus));
  await eventually(async () => {
    // Saving the text and its exact encrypted receipt is atomic, but the
    // receiver may lose foreground before publishing that receipt while Host
    // advances F/C. Give both the receipt publisher and the sender's inbox
    // an uninterrupted foreground interval around a bounded consent retry.
    if (managed && Date.now() >= nextReceiptReceiverWake) {
      const resumed = await receiver.call('resumeFriendsConversation');
      assert.ok(!['locked', 'unavailable'].includes(resumed.status));
      await new Promise(resolve => setTimeout(resolve, 35_000));
      const afterReceiver = await readCurrentDeliveryStatus();
      if (receiptDelivered(afterReceiver)) return afterReceiver;
      const senderResumed = await sender.call('resumeFriendsConversation');
      assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
      await new Promise(resolve => setTimeout(resolve, 35_000));
      nextReceiptReceiverWake = Date.now() + 5_000;
    }
    return readCurrentDeliveryStatus();
  }, receiptDelivered,
  'authenticated device receipt', managed ? 240_000 : 90_000);
  if (!managed) {
    const roster = await receiver.call('listFriendsOwnDevices', receiver.identity.profileId);
    assert.equal(roster.status, 'ready', 'installed receiver roster unavailable for preview publication check');
    const localDevices = roster.devices.filter(device => device.current === true);
    assert.equal(localDevices.length, 1, 'installed receiver must identify exactly one current device');
    try {
      await eventually(() => readRelayPreviewCount(localDevices[0].deviceId), count => count > 0,
        'installed signed receiver preview capability publication', 30_000);
    } catch (error) {
      const stages = receiver.stderr.match(/FRIENDS_STOCK_QA_PREVIEW [^\r\n]*/gu)?.slice(-8) ?? [];
      throw new Error(`${error.message}; receiver preview stages: ${JSON.stringify(stages)}`, { cause: error });
    }
    assert.equal(await readOriginalFetchCount(), 0, 'preview capability publication fetched the encrypted original');
  }
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'text-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-b38-start')), Boolean,
      'managed Host disclosure bootstrap after ordinary text', 120_000);
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const pinned = await client.call('installFriendsCommonCommunityHostPin', peerId,
        input.communityHostBundle, input.communityHostFingerprint);
      assert.deepEqual(pinned,
        { status: 'ready', issuerKeyId: input.communityHostFingerprint },
        'Installed Community Host pin was not accepted from independent Manager export');
    }
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const result = await client.callWithConfirmation('activateFriendsCommonCommunity',
        peerId, input.communityHostBundle);
      assert.ok(['waiting', 'waiting-peer'].includes(result?.status),
        `Installed Community consent ${index + 1} was not recorded: ${JSON.stringify(result)}`);
      writeFileSync(path.join(input.barrierDir, `b38-consent-${index + 1}`), result.status, { flag: 'wx' });
      await eventually(() => existsSync(path.join(input.barrierDir, `continue-b38-consent-${index + 1}`)),
        Boolean, `managed Host reopen after Community consent ${index + 1}`, 120_000);
    }
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const card = await eventually(() => client.call('readFriendsCommonCommunityCard',
        peerId, input.communityHostBundle), result => result?.status === 'ready',
      `installed Community card ${index + 1}`, 120_000);
      assert.equal(card.status, 'ready');
      writeFileSync(path.join(input.barrierDir, `b38-card-${index + 1}`), 'ready', { flag: 'wx' });
    }
    const revoked = await clients[0].callWithConfirmation('revokeFriendsCommonCommunity',
      clients[1].identity.profileId, input.communityHostBundle);
    assert.equal(revoked?.status, 'revoked', 'Installed Community revoke remained local or ambiguous');
    writeFileSync(path.join(input.barrierDir, 'b38-revoked'), 'revoked', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-b38-revoked')), Boolean,
      'managed Host reopen after Community revoke', 120_000);
    for (const [index, client] of clients.entries()) {
      const peerId = clients[1 - index].identity.profileId;
      const card = await eventually(() => client.call('readFriendsCommonCommunityCard',
        peerId, input.communityHostBundle), result => result?.status === 'unavailable',
      `installed Community revoke closes card ${index + 1}`, 120_000);
      assert.equal(card.status, 'unavailable');
    }
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-send')), Boolean,
      'managed Relay reopen before attachment', 120_000);
  }
  const attachmentName = `installed-friends-${Date.now().toString(36)}.png`;
  const attachmentOpen = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(attachmentOpen.status, 'ready');
  assert.ok(attachmentOpen.canSendGallery && attachmentOpen.attachmentToken,
    'installed Friends gallery is unavailable on the managed Relay');
  await sender.focus('installed attachment selection');
  const selectedFile = await sender.evaluate(`(async () => {
    const canvas = document.createElement('canvas');
    canvas.width = 2; canvas.height = 2;
    const context = canvas.getContext('2d');
    context.fillStyle = '#2457a9'; context.fillRect(0, 0, 2, 2);
    context.fillStyle = '#f1b930'; context.fillRect(1, 1, 1, 1);
    const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
    if (!blob || blob.type !== 'image/png') throw new Error('PNG fixture encoding failed');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    const selection = await window.desktop.pasteFriendsGallery({
      peerId: ${JSON.stringify(receiver.identity.profileId)}, token: ${JSON.stringify(attachmentOpen.attachmentToken)},
      files: [{ name: ${JSON.stringify(attachmentName)}, bytes }],
    });
    return { selection, bytes: Array.from(bytes) };
  })()`);
  assert.equal(selectedFile.selection?.status, 'selected',
    `installed attachment selection: ${JSON.stringify(selectedFile.selection)}`);
  assert.equal(selectedFile.selection.attachments?.length, 1);
  assert.equal(selectedFile.selection.attachments[0].name, attachmentName);
  assert.equal(selectedFile.selection.attachments[0].mediaType, 'image/png');
  // Pasting publishes a timeline change. The installed renderer may reopen
  // the conversation and rotate its one-use attachment audience before the
  // next CDP call. Restore the exact protected draft under the current token.
  const refreshedAttachment = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(refreshedAttachment.status, 'ready');
  assert.ok(refreshedAttachment.canSendGallery && refreshedAttachment.attachmentToken);
  const restoredDraft = await sender.call('getFriendsGalleryDraft', {
    peerId: receiver.identity.profileId, token: refreshedAttachment.attachmentToken,
  });
  assert.equal(restoredDraft.status, 'selected', `installed attachment draft restore: ${JSON.stringify(restoredDraft)}`);
  assert.deepEqual(restoredDraft.attachments, selectedFile.selection.attachments,
    'installed attachment draft changed after conversation refresh');
  assert.equal(restoredDraft.draftToken, selectedFile.selection.draftToken);
  const sentFile = await sender.call('sendFriendsGallery', {
    peerId: receiver.identity.profileId, token: refreshedAttachment.attachmentToken,
    draftToken: restoredDraft.draftToken, caption: '',
  });
  assert.equal(sentFile.status, 'queued', `installed attachment queue: ${JSON.stringify(sentFile)}`);
  let publishedFile;
  try {
    publishedFile = await eventually(() => sender.call('openFriendsConversation', receiver.identity.profileId), page =>
      page?.status === 'ready' && page.items?.some(item => item.direction === 'outgoing' &&
        item.attachment?.name === attachmentName && ['relay-accepted', 'device-delivered', 'read'].includes(item.deliveryStatus)),
    'installed encrypted attachment Relay publication', 150_000);
  } catch (error) {
    const stages = sender.stderr.match(/FRIENDS_STOCK_QA_FILE [A-Za-z0-9_-]+ [A-Za-z0-9_-]+/gu)?.slice(-12) ?? [];
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId).catch(() => null);
    const diagnostics = current?.draftToken
      ? await sender.call('readFriendsRelayDiagnostics', receiver.identity.profileId, current.draftToken)
        .catch(diagnosticError => ({ status: 'unavailable', reason: diagnosticError.message })) : null;
    throw new Error(`${error.message}; file stages: ${stages.join(', ') || 'none'}; ` +
      `sender diagnostics: ${JSON.stringify(diagnostics)}`, { cause: error });
  }
  const attachmentMessage = publishedFile.items.find(item => item.direction === 'outgoing' &&
    item.attachment?.name === attachmentName);
  assert.match(attachmentMessage.messageId, /^[a-f0-9]{64}$/u);
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'attachment-committed'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-receive')), Boolean,
      'managed Relay reopen before attachment receive', 120_000);
  }
  await receiver.call('resumeFriendsConversation');
  await eventually(() => receiver.call('openFriendsConversation', sender.identity.profileId), page =>
    page?.status === 'ready' && page.items?.some(item => item.messageId === attachmentMessage.messageId &&
      item.attachment?.name === attachmentName && item.attachment.mediaType === 'image/png'),
  'installed authenticated attachment notification', 90_000);
  const peerId = sender.identity.profileId;
  const peerRow = `Array.from(document.querySelectorAll('.friends-directory-conversation')).find(row => {
    const label = row.getAttribute('aria-label');
    return label === ${JSON.stringify(peerId)} || label?.endsWith(${JSON.stringify(', ' + peerId)});
  })`;
  async function openRenderedConversation(description) {
    await receiver.focus(description);
    await receiver.evaluate('document.querySelector(".member-home")?.click(); true');
    await eventually(() => receiver.evaluate('Boolean(document.querySelector(".friends-nav-friends"))'),
      Boolean, 'installed Friends navigation', 30_000);
    await receiver.evaluate('document.querySelector(".friends-nav-friends").click(); true');
    await eventually(() => receiver.evaluate(`Boolean(${peerRow})`), Boolean,
      'installed received conversation row', 30_000);
    await receiver.evaluate(`(${peerRow}).click(); true`);
  }
  if (!managed) {
    // The source-qualified stock profile and this disposable Relay both opt in
    // to addressed v5 previews. Verify the pending JPEG before any original
    // download request is made by this Client.
    let pendingPreview;
    try {
      pendingPreview = await eventually(() => receiver.call('openFriendsConversation', sender.identity.profileId), page =>
        page?.status === 'ready' && page.items?.some(item => item.messageId === attachmentMessage.messageId &&
          item.attachmentThumbnailAvailable === true),
      'installed addressed preview before original download', 30_000);
    } catch (error) {
      const markers = [sender.stderr, receiver.stderr].map(value =>
        value.match(/FRIENDS_STOCK_QA_PREVIEW [^\r\n]*/gu)?.slice(-4) ?? []);
      throw new Error(`${error.message}; preview stages: ${JSON.stringify(markers)}`, { cause: error });
    }
    assert.ok(pendingPreview.items.some(item => item.messageId === attachmentMessage.messageId &&
      item.attachmentThumbnailAvailable === true));
    await receiver.focus('installed pending attachment thumbnail');
    const thumbnail = await receiver.evaluate(`(async () => {
      const result = await window.desktop.previewFriendsAttachment({
        peerId: ${JSON.stringify(sender.identity.profileId)}, messageId: ${JSON.stringify(attachmentMessage.messageId)},
        thumbnail: true,
      });
      return result.status === 'ready'
        ? { status: result.status, mediaType: result.mediaType, bytes: Array.from(new Uint8Array(result.bytes)) }
        : { status: result.status };
    })()`);
    assert.equal(thumbnail.status, 'ready', `installed pending thumbnail: ${JSON.stringify(thumbnail)}`);
    assert.equal(thumbnail.mediaType, 'image/jpeg');
    assert.ok(thumbnail.bytes.length > 3 && thumbnail.bytes.length <= 12_288);
    assert.deepEqual(thumbnail.bytes.slice(0, 3), [0xff, 0xd8, 0xff]);
    await openRenderedConversation('rendered pending attachment thumbnail');
    await eventually(() => receiver.evaluate(`Boolean(document.querySelector(
      '.friends-conversations-messages [id$="incoming:${attachmentMessage.messageId}"] .friends-attachment-thumbnail')?.naturalWidth)`),
    Boolean, 'installed JPEG thumbnail rendered before original download', 30_000);
    assert.equal(await readOriginalFetchCount(), 0, 'pending thumbnail fetched the encrypted original');
  }
  if (managed) {
    writeFileSync(path.join(input.barrierDir, 'attachment-received'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-attachment-download')), Boolean,
      'managed Relay reopen before attachment download', 120_000);
  }
  const download = await receiver.call('requestFriendsAttachmentDownload', {
    peerId: sender.identity.profileId, messageId: attachmentMessage.messageId,
  });
  assert.equal(download.status, 'queued', `installed attachment download: ${JSON.stringify(download)}`);
  const previewExpression = `(async () => {
    const result = await window.desktop.previewFriendsAttachment({
      peerId: ${JSON.stringify(sender.identity.profileId)}, messageId: ${JSON.stringify(attachmentMessage.messageId)},
    });
    return result.status === 'ready'
      ? { status: result.status, mediaType: result.mediaType, bytes: Array.from(new Uint8Array(result.bytes)) }
      : { status: result.status };
  })()`;
  await receiver.focus('installed attachment preview');
  let downloadedFile;
  try {
    downloadedFile = await eventually(() => receiver.evaluate(previewExpression),
      result => result?.status === 'ready', 'installed decrypted attachment preview', 150_000);
  } catch (error) {
    const page = await receiver.call('openFriendsConversation', sender.identity.profileId).catch(() => null);
    const row = page?.items?.find(item => item.messageId === attachmentMessage.messageId);
    const diagnostics = page?.draftToken
      ? await receiver.call('readFriendsRelayDiagnostics', sender.identity.profileId, page.draftToken).catch(() => null) : null;
    const stages = receiver.stderr.match(/FRIENDS_STOCK_QA_INBOX_FILE [a-z0-9-]+ [A-Za-z0-9_-]+/gu)?.slice(-16) ?? [];
    throw new Error(`${error.message}; ${JSON.stringify({ downloadRequest: download.status,
      item: row && { attachmentDownload: row.attachmentDownload, attachmentExpiresAtMs: row.attachmentExpiresAtMs,
        attachmentRequestExpiresAtMs: row.attachmentRequestExpiresAtMs, deliveryStatus: row.deliveryStatus },
      diagnostics, stages })}`, { cause: error });
  }
  assert.equal(downloadedFile.mediaType, 'image/png');
  assert.deepEqual(downloadedFile.bytes, selectedFile.bytes, 'received attachment bytes differ from selected PNG');
  if (!managed) assert.ok(await readOriginalFetchCount() > 0, 'explicit original download never reached Relay');
  await Promise.all(clients.map(client => client.close()));
  for (const client of clients) await client.start();
  for (const client of clients) assert.deepEqual(
    await client.call('readFriendsCommonCommunityAvailability'), { status: communityAvailability },
    'Installed B38 capability changed after protected profile reopen');
  const reopened = await eventually(
    () => sender.call('openFriendsConversation', receiver.identity.profileId),
    page => page?.status === 'ready', 'outgoing SQLCipher history after installed restart', 30_000);
  assert.ok(reopened.items?.some(item => item.messageId === sent.messageId && item.text === message),
    'SQLCipher reopen lost the authenticated outgoing message');
  const reopenedAttachment = await eventually(
    () => receiver.call('openFriendsConversation', sender.identity.profileId),
    page => page?.status === 'ready', 'incoming SQLCipher history after installed restart', 30_000);
  assert.ok(reopenedAttachment.items?.some(item => item.messageId === attachmentMessage.messageId &&
    item.attachment?.name === attachmentName), 'SQLCipher reopen lost the authenticated attachment');
  const reopenedPreview = await receiver.evaluate(previewExpression);
  assert.equal(reopenedPreview.status, 'ready', `installed attachment reopen: ${JSON.stringify(reopenedPreview)}`);
  assert.deepEqual(reopenedPreview.bytes, selectedFile.bytes, 'protected attachment bytes changed after restart');
  // The protected inbox assertion above proves receipt, but the installed
  // renderer must also expose that same text through the ordinary Paw route.
  await openRenderedConversation('rendered received text');
  await eventually(() => receiver.evaluate(`Array.from(document.querySelectorAll(
    '.friends-conversations-messages .member-message-text')).some(row =>
      row.textContent?.trim() === ${JSON.stringify(message)})`), Boolean,
  'authenticated text rendered in installed Friends conversation', 30_000);
  if (managed) {
    for (const [index, client] of clients.entries()) {
      assert.deepEqual(await client.call('readFriendsCommonCommunityAvailability'), { status: 'ready' },
        'Installed B38 QA lane was lost after SQLCipher reopen');
      const card = await client.call('readFriendsCommonCommunityCard',
        clients[1 - index].identity.profileId, input.communityHostBundle);
      assert.equal(card?.status, 'unavailable',
        'Installed Community revoke was resurrected after SQLCipher reopen');
    }
    writeFileSync(path.join(input.barrierDir, 'clients-reopened'), 'ready', { flag: 'wx' });
    await eventually(() => existsSync(path.join(input.barrierDir, 'continue-post-reopen-send')), Boolean,
      'managed Relay recovery after installed Client restart', 600_000);
  }
  const postReopenText = 'Installed post-restart delivery ' + Date.now().toString(36);
  const postReopenOpen = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.equal(postReopenOpen.status, 'ready');
  assert.ok(postReopenOpen.sendToken && postReopenOpen.deliveryToken);
  let postReopenSend = await sender.call('sendFriendsConversation', receiver.identity.profileId,
    postReopenText, postReopenOpen.sendToken);
  if (postReopenSend.status === 'invalid-request') {
    // A renderer refresh may replace the one-use token before handoff. This
    // exact refusal stages no ciphertext, so one fresh explicit send is safe.
    await sender.focus('refresh post-restart send scope');
    postReopenSend = await sender.evaluate(`(async () => {
      const peerId = ${JSON.stringify(receiver.identity.profileId)};
      const page = await window.desktop.openFriendsConversation(peerId);
      if (page?.status !== 'ready' || !page.sendToken) return { status: 'unavailable' };
      return window.desktop.sendFriendsConversation(peerId, ${JSON.stringify(postReopenText)}, page.sendToken);
    })()`);
  }
  assert.ok(['queued', 'recovered'].includes(postReopenSend.status),
    `installed post-restart send: ${JSON.stringify(postReopenSend)}`);
  assert.notEqual(postReopenSend.messageId, sent.messageId,
    'post-restart send reused the earlier message ID');
  const postReopenSenderPage = await sender.call('openFriendsConversation', receiver.identity.profileId);
  assert.ok(postReopenSenderPage.items?.some(item => item.messageId === postReopenSend.messageId &&
    item.text === postReopenText), 'protected post-restart send did not commit the new text');
  let postReopenDeliveryToken = postReopenOpen.deliveryToken;
  async function postReopenDelivery() {
    let reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
      postReopenDeliveryToken, [postReopenSend.messageId]);
    if (reply?.status !== 'invalid-request') return reply;
    const current = await sender.call('openFriendsConversation', receiver.identity.profileId);
    assert.equal(current.status, 'ready');
    assert.ok(current.deliveryToken);
    postReopenDeliveryToken = current.deliveryToken;
    reply = await sender.call('readFriendsDeliveryStatuses', receiver.identity.profileId,
      postReopenDeliveryToken, [postReopenSend.messageId]);
    return reply;
  }
  const hasPostReopenStatus = statuses => reply => reply?.status === 'ready' &&
    reply.items?.some(item => item.messageId === postReopenSend.messageId &&
      statuses.includes(item.deliveryStatus));
  await eventually(async () => {
    const current = await postReopenDelivery();
    if (hasPostReopenStatus(['relay-accepted', 'device-delivered', 'read'])(current)) return current;
    const resumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return postReopenDelivery();
  }, hasPostReopenStatus(['relay-accepted', 'device-delivered', 'read']),
  'post-restart Relay publication', managed ? 300_000 : 120_000);
  await eventually(async () => {
    const resumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(resumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return receiver.call('openFriendsConversation', sender.identity.profileId);
  }, page => page?.status === 'ready' && page.items?.some(item => item.text === postReopenText),
  'post-restart authenticated receive', managed ? 240_000 : 90_000);
  await eventually(async () => {
    const current = await postReopenDelivery();
    if (hasPostReopenStatus(['device-delivered', 'read'])(current)) return current;
    const receiverResumed = await receiver.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(receiverResumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    const senderResumed = await sender.call('resumeFriendsConversation');
    assert.ok(!['locked', 'unavailable'].includes(senderResumed.status));
    await new Promise(resolve => setTimeout(resolve, managed ? 35_000 : 5_000));
    return postReopenDelivery();
  }, hasPostReopenStatus(['device-delivered', 'read']),
  'post-restart authenticated device receipt', managed ? 300_000 : 120_000);
  const linkedSibling = await qualifyLinkedSibling(postReopenText, postReopenSend.messageId);
  console.log(JSON.stringify({ result: managed ? 'FRIENDS_MANAGED_INSTALLED_RELAY_E2E_PASS' : 'FRIENDS_STOCK_INSTALLED_RELAY_E2E_PASS',
    profiles: clients.map(client => client.identity.profileId), relayId: input.relayId, syntheticPublicAlias: true,
    internetReachabilityQualified: false, messageId: sent.messageId, receiptQualified: true,
    attachmentQualified: true, attachmentReopenQualified: true,
    pendingPreviewIPCQualified: !managed, pendingPreviewUIQualified: !managed,
    pendingOriginalFetchZeroQualified: !managed,
    renderedConversationUIQualified: true, postReopenDeliveryQualified: true,
    sharedCommunityInstalledConsentCardRevokeQualified: managed,
    sharedCommunityQACapabilityQualified: communityAvailability === 'ready',
    sharedCommunityDisclosureQualified: false,
    managedRelayRestartQualified: managed, managedRelayQualified: managed,
    linkedSibling }));
} finally {
  for (const client of clients) await client.close();
}
