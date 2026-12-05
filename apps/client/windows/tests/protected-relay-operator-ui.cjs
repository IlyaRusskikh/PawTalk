const assert = require('node:assert/strict');
const { app, BrowserWindow } = require('electron');
const { join } = require('node:path');
const { tmpdir } = require('node:os');

app.setPath('userData', join(tmpdir(), `pawtalk-relay-operator-ui-${process.pid}`));
app.disableHardwareAcceleration();
const watchdog = setTimeout(() => app.exit(1), 80_000);

app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false, width: 900, height: 680,
    webPreferences: { offscreen: true, sandbox: true, contextIsolation: true, backgroundThrottling: false } });
  const run = script => win.webContents.executeJavaScript(script, true);
  const until = async (condition, label) => {
    for (let attempt = 0; attempt < 150; attempt++) {
      if (await run(condition)) return;
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    throw new Error(label + '\n' + await run('document.body.innerText'));
  };
  const nav = '.protected-server-settings .settings-nav button';
  const content = '.protected-server-settings .settings-content';
  const button = (label, selector = `${content} button`) =>
    `[...document.querySelectorAll(${JSON.stringify(selector)})].find(item => item.textContent.trim() === ${JSON.stringify(label)})`;
  const click = (label, selector) => run(`${button(label, selector)}.click()`);
  const newTime = new Date(Date.now() + 96 * 60 * 60 * 1000);
  const localTime = new Date(newTime.getTime() - newTime.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
  async function openFixture(language, role) {
    const english = language === 'en';
    await win.loadURL(`${process.env.PAWTALK_UI_TEST_URL}/tests/notifications.html?language=${language}&protected=${role === 'community' ? 'owner' : 'relay-only'}`);
    await until("!!document.querySelector('.member-server-list button')", 'Community listed');
    await run(`(() => {
      const saved = window.desktop.membership;
      const role = ${JSON.stringify(role)};
      const profile = '8'.repeat(64);
      const now = Date.now();
      const expiry = now + 86_400_000;
      let banned = false;
      let staged;
      let policyLimit = 0;
      let policyReview;
      const schedule = window.setInterval;
      window.setInterval = (callback, delay, ...args) => {
        if (delay === 15_000) window.recheckRelay = callback;
        return schedule(callback, delay, ...args);
      };
      window.relayCalls = [];
      window.desktop.membership = async (action, input) => {
        if (!action.startsWith('relay.operator.')) return saved(action, input);
        window.relayCalls.push({ action, input });
        if (action.endsWith('.access')) return { value: role === 'community' || window.relayAccessRevoked ? null : {
          viewId: (window.relayReadOnly ? 'd' : 'c').repeat(32),
          canList: !['view', 'observe', 'invites', 'policy'].includes(role), ...(role === 'invites' && { canManageInvites: true }),
          ...(role === 'observe' && { canViewHealth: true, canViewAudit: true }), ...(role === 'policy' && { canManageGrantPolicy: true, canViewHealth: true }),
        } };
        if (action.startsWith('relay.operator.grantPolicy.')) {
          if (action.endsWith('.read')) return { value: { viewId: '4'.repeat(32), hostMaxGrantLifetimeMs: 7_200_000,
            configuredMaxGrantLifetimeMs: policyLimit, effectiveMaxGrantLifetimeMs: policyLimit || 7_200_000 } };
          if (action.endsWith('.preview')) {
            policyReview = { previewId: '5'.repeat(32), configuredMaxGrantLifetimeMs: policyLimit, maxGrantLifetimeMs: input.maxGrantLifetimeMs };
            return { value: policyReview };
          }
          if (action.endsWith('.commit')) {
            if (window.stalePolicy) {
              policyLimit = 5_400_000;
              window.stalePolicy = false;
              return { error: { code: 'RELAY_OPERATOR_HEAD_CHANGED' } };
            }
            policyLimit = policyReview.maxGrantLifetimeMs;
          }
          return { value: undefined };
        }
        if (action.startsWith('relay.operator.invites.')) {
          window.invitationRows ??= [{ inviteId: '4'.repeat(64), profileId: profile, expiresAtMs: now - 1000, grantExpiresAtMs: expiry, state: 0 }];
          if (action.endsWith('.list')) return { value: { pageId: 'a'.repeat(32), entries: window.invitationRows, hasMore: false } };
          if (action.endsWith('.preview')) {
            window.invitationCandidate = input.kind === 'create'
              ? { ...input, inviteId: (window.inviteCopyFailure ? '6' : '5').repeat(64), state: 0 }
              : { ...window.invitationRows.find(row => row.inviteId === input.inviteId), kind: 'revoke' };
            return { value: { ...window.invitationCandidate, previewId: 'e'.repeat(32), validUntilMs: now + 45_000 } };
          }
          if (action.endsWith('.cancel')) { window.invitationCandidate = undefined; return { value: undefined }; }
          if (action.endsWith('.commit')) {
            const candidate = window.invitationCandidate;
            if (candidate.kind === 'revoke') {
              window.invitationRows = window.invitationRows.map(row => row.inviteId === candidate.inviteId ? { ...row, state: 2 } : row);
            } else {
              window.invitationRows.push(candidate);
              if (window.inviteCopyFailure) return { error: { code: 'RELAY_INVITATION_COPY_FAILED' } };
              window.invitationCopyCount = (window.invitationCopyCount ?? 0) + 1;
            }
            return { value: { kind: candidate.kind } };
          }
        }
        if (action.endsWith('.health')) {
          const health = { observedAtMs: now, desiredMode: 'running', appliedMode: null, health: 'unknown', pressure: 'constrained',
            diskPressure: 'low', brokerObservation: 'failed', metrics: { profiles: { value: 0, limit: 3 } } };
          if (window.deferHealth) return new Promise(resolve => {
            window.finishHealth = () => resolve({ value: { ...health, metrics: { profiles: { value: 999 } } } });
          });
          return { value: health };
        }
        if (action.endsWith('.audit')) {
          const start = now - now % 60_000;
          return { value: { observedAtMs: now, coverageStartedAtMs: start - 240_000, earlierWindowsUnavailable: true,
            windows: [{ startMs: start - 60_000, partial: false, counts: { grantIssued: 2 } }, { startMs: start, partial: true, counts: {} }] } };
        }
        if (action.endsWith('.list')) return { value: { pageId: 'a'.repeat(32), hasMore: !input.pageId, canEdit: !window.relayReadOnly && (role === 'manage' || role === 'mutate'),
          ...(role === 'mutate' && { canReadProfileStatus: true, canMutate: true }),
          ...(role === 'details' && { canReadProfileStatus: true, canReadProfileDetails: true }), entries: [
          { profileId: profile, grantId: 'grant-1', source: 1, issuedAtMs: now, expiresAtMs: expiry },
          { profileId: 'old_profile', grantId: 'old_grant', source: 2, issuedAtMs: now, expiresAtMs: expiry },
        ] } };
        if (action.endsWith('.previewExpiry')) return { value: { previewId: 'b'.repeat(32), profileId: input.profileId, grantId: input.grantId,
          oldExpiresAtMs: expiry, expiresAtMs: input.expiresAtMs, validUntilMs: now + 45_000 } };
        if (action.endsWith('.commitExpiry')) return { error: { code: 'RELAY_GRANT_CHANGED' } };
        if (action.endsWith('.profileStatus')) {
          if (role === 'details') return new Promise(resolve => {
            window.finishProfileStatus = () => resolve({ value: { profileId: input.profileId, banned: false } });
          });
          return { value: { profileId: input.profileId, banned } };
        }
        if (action.endsWith('.profileDetails')) return { value: {
          profileId: input.profileId, observedAtMs: now, deviceCount: 0, lastActivityAtMs: now - 60_000,
        } };
        if (action.endsWith('.previewAction')) {
          staged = input;
          return { value: { previewId: 'c'.repeat(32), profileId: input.profileId, grantId: input.grantId || (input.kind === 'issue' ? 'd'.repeat(64) : undefined),
            expiresAtMs: input.expiresAtMs, validUntilMs: now + 45_000 } };
        }
        if (action.endsWith('.commitAction')) {
          if (staged.kind === 'ban' || staged.kind === 'lift') banned = staged.kind === 'ban';
          return { value: { kind: staged.kind } };
        }
        return { value: undefined };
      };
    })()`);
    await run("document.querySelector('.member-server-list button').click()");
    await until("!!document.querySelector('#server-channels .member-channel')", 'Protected settings entry becomes reachable');
    await run("document.querySelector('.protected-server-title').click()");
    const settings = english ? 'Server settings' : 'Настройки сервера';
    await until(`!!${button(settings, '.member-context button')}`, 'Server settings menu appears');
    await click(settings, '.member-context button');
    await until("window.relayCalls.some(call => call.action === 'relay.operator.access')", 'Relay scope probe runs inside settings');
  }
  async function enterDate() {
    await run(`(() => {
      const input = document.querySelector(${JSON.stringify(content)} + ' input[type=datetime-local]');
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(localTime)});
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }
  try {
    for (const language of ['ru', 'en']) {
      const word = (ru, en) => language === 'en' ? en : ru;
      await openFixture(language, 'community');
      await until(`!!${button(word('Роли', 'Roles'), nav)}`, 'Community administrator can still manage roles');
      assert.equal(await run(`!!${button('Relay', nav)}`), false);
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.list')).length"), 0);

      await openFixture(language, 'view');
      await until(`!!${button('Relay', nav)}`, 'Explicit Relay View can reach settings without Community administration');
      assert.equal(await run(`!!${button(word('Роли', 'Roles'), nav)}`), false);
      await click('Relay', nav);
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.list')).length"), 0);
      assert.ok(await run(`document.querySelector(${JSON.stringify(content)}).textContent.includes(${JSON.stringify(
        word('отдельное разрешение', 'a separate permission'))})`));

      await openFixture(language, 'read');
      await until(`!!${button('Relay', nav)}`, 'Read-only Relay panel appears');
      await click('Relay', nav);
      await until(`document.querySelector(${JSON.stringify(content)}).textContent.includes('old_profile')`, 'Legacy profile can be read');
      assert.equal(await run(`!!${button(word('Изменить срок допуска', 'Change grant expiry'))}`), false);
      await click(word('Следующая страница', 'Next page'));
      await until("window.relayCalls.some(call => call.action.endsWith('.list') && call.input.pageId)", 'Pagination passes only an opaque page handle');
      assert.deepEqual(await run("Object.keys(window.relayCalls.find(call => call.action.endsWith('.list') && call.input.pageId).input).sort()"), ['pageId', 'serverId']);

      await openFixture(language, 'manage');
      await until(`!!${button('Relay', nav)}`, 'Relay management panel appears');
      await click('Relay', nav);
      const edit = word('Изменить срок допуска', 'Change grant expiry');
      const review = word('Проверить изменение', 'Review change');
      const confirm = word('Подтвердить изменение', 'Confirm change');
      await until(`!!${button(edit)}`, 'Valid Friends profile can be edited');
      assert.equal(await run(`[...document.querySelectorAll(${JSON.stringify(content + ' button')})].filter(item => item.textContent.trim() === ${JSON.stringify(edit)}).length`), 1);
      await click(edit);
      await enterDate();
      await until(`!${button(review)}.disabled`, 'New date enables review');
      await click(review);
      await until(`!!${button(confirm)}`, 'Exact target is ready for confirmation');
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.commitExpiry')).length"), 0);
      await click(word('Отмена', 'Cancel'));
      await until("window.relayCalls.some(call => call.action.endsWith('.cancelExpiry'))", 'Cancel discards the Main preview');
      await click(edit);
      await enterDate();
      await click(review);
      await until(`!!${button(confirm)}`, 'Second preview appears');
      await click(confirm);
      const changed = word('Данные Relay изменились.', 'Relay data changed.');
      await until(`document.querySelector(${JSON.stringify(content + ' [role=alert]')})?.textContent.includes(${JSON.stringify(changed)})`, 'Stale commit clears the list and asks for refresh');
      assert.equal(await run(`!!${button(edit)}`), false);
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.commitExpiry')).length"), 1);
      await openFixture(language, 'manage');
      await run(`Object.defineProperty(document, 'hidden', { value: false });
        document.hasFocus = () => true;
        window.recheckRelay();`);
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.access')).length"), 1);
      await until(`!!${button('Relay', nav)}`, 'Relay scope is known before foreground recheck');
      await click('Relay', nav);
      await until(`!!${button(edit)}`, 'Management actions are available before reassignment');
      await click(edit);
      await enterDate();
      await click(review);
      await until(`!!${button(confirm)}`, 'An uncommitted management preview is visible');
      await until("window.relayCalls.filter(call => call.action.endsWith('.access')).length === 2", 'Entering Relay rechecks access');
      await run('document.hasFocus = () => false; window.recheckRelay();');
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.access')).length"), 2);
      await run('document.hasFocus = () => true; window.recheckRelay();');
      await until("window.relayCalls.filter(call => call.action.endsWith('.access')).length === 3", 'Active tab refreshes access');
      assert.ok(await run(`!!${button(confirm)}`), 'Unchanged scope discarded the current confirmation');
      await run('window.relayReadOnly = true; window.recheckRelay();');
      await until(`!${button(confirm)} && document.querySelector(${JSON.stringify(content)}).textContent.includes('old_profile')`,
        'Losing UsersManage clears the preview but retains UsersView');
      assert.equal(await run(`!!${button(edit)}`), false);
      assert.equal(await run("window.relayCalls.some(call => call.action.endsWith('.commitExpiry'))"), false);
      await click(word('Профиль сервера', 'Server profile'), nav);
      await until(`!${button('Relay', nav)}.getAttribute('aria-current') && !document.querySelector(${JSON.stringify(content)}).textContent.includes('old_profile')`,
        'Leaving Relay hides the grant list');
      const checks = await run("window.relayCalls.filter(call => call.action.endsWith('.access')).length");
      await run('window.relayAccessRevoked = true; window.recheckRelay();');
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.access')).length"), checks);
      await click('Relay', nav);
      await until(`!${button('Relay', nav)} && !document.querySelector(${JSON.stringify(content)}).textContent.includes('old_profile')`,
        'Reentering discovers loss of all scopes and removes the Relay tab');

      await openFixture(language, 'mutate');
      await until(`!!${button('Relay', nav)}`, 'Expanded Relay panel appears');
      await click('Relay', nav);
      const checkProfile = word('Проверить профиль Relay', 'Check Relay profile');
      await until(`!!${button(checkProfile)}`, 'Status lookup available after capability projection');
      await run(`(() => {
        const input = document.querySelector(${JSON.stringify(content)} + ' input:not([type=datetime-local])');
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, '8'.repeat(64));
        input.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      async function act(kind, label, expected, withDate = false) {
        const selector = `${content} .modal-actions button`;
        await until(`!!${button(label, selector)}`, 'Explicit action becomes available: ' + kind);
        await click(label, selector);
        if (withDate) await enterDate();
        await click(review);
        await until(`!!${button(confirm)}`, 'Explicit confirmation for ' + kind);
        const lastReview = await run("window.relayCalls.filter(call => call.action.endsWith('.previewAction')).at(-1).input");
        assert.equal(lastReview.kind, kind);
        assert.equal(lastReview.profileId, '8'.repeat(64));
        if (kind === 'revoke') assert.equal(lastReview.grantId, 'grant-1');
        const commits = await run("window.relayCalls.filter(call => call.action.endsWith('.commitAction')).length");
        await click(confirm);
        await until(`document.querySelector(${JSON.stringify(content + ' [role=status]')})?.textContent.includes(${JSON.stringify(expected)})`, 'Confirmation receipt for ' + kind);
        assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('.commitAction')).length"), commits + 1);
        assert.deepEqual(await run("Object.keys(window.relayCalls.filter(call => call.action.endsWith('.commitAction')).at(-1).input).sort()"), ['previewId', 'serverId']);
        await until(`!!${button(checkProfile)}`, 'List refreshed after ' + kind);
      }
      await click(checkProfile);
      await act('issue', word('Выдать допуск Relay', 'Issue Relay grant'), word('Допуск Relay выдан.', 'Relay grant issued.'), true);
      await act('revoke', word('Отозвать допуск Relay', 'Revoke Relay grant'), word('Допуск Relay отозван.', 'Relay grant revoked.'));
      await click(checkProfile);
      await act('ban', word('Заблокировать профиль в Relay', 'Ban profile from Relay'), word('Профиль заблокирован в Relay.', 'Profile is banned from Relay.'));
      await click(checkProfile);
      await act('lift', word('Снять блокировку профиля в Relay', 'Lift Relay profile ban'), word('Блокировка профиля в Relay снята.', 'Relay profile ban lifted.'));
      await openFixture(language, 'observe');
      await until(`!!${button('Relay', nav)}`, 'Observations available without any Community or grant-list rights');
      await click('Relay', nav);
      const healthTab = word('Состояние Relay', 'Relay health');
      const auditTab = word('Аудит Relay', 'Relay audit');
      const output = 'document.querySelector(' + JSON.stringify(content) + ').textContent';
      const zero = word('0 из 3', '0 of 3');
      await until(`${output}.includes(${JSON.stringify(zero)})`, 'Measured zero is displayed');
      assert.equal(await run(`${output}.includes(${JSON.stringify(word('Размер очереди Relay, байт', 'Relay queue bytes'))})`), false);
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('Не удалось получить состояние брокера Relay', 'Could not read Relay broker status'))})`));
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('Мало места на диске Relay', 'Relay is low on disk space'))})`));
      assert.equal(await run("window.relayCalls.some(call => call.action.endsWith('.audit') || call.action.endsWith('.list'))"), false);
      await run('window.deferHealth = true');
      await click(word('Обновить показания Relay', 'Refresh Relay observations'));
      await until('typeof window.finishHealth === "function"', 'Refresh remains pending');
      await click(auditTab);
      await until(`${output}.includes(${JSON.stringify(word('Неполный интервал', 'Partial window'))})`, 'Aggregate audit is expandable independently');
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('Выданные допуски Relay', 'Relay grants issued'))})`));
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('Более ранние минутные интервалы недоступны.', 'Earlier minute windows are unavailable.'))})`));
      await run('window.finishHealth(); window.deferHealth = false');
      assert.equal(await run(`${output}.includes('999')`), false);
      await click(healthTab);
      await until(`${output}.includes(${JSON.stringify(zero)})`, 'Reopening Health issues a fresh observation');
      await openFixture(language, 'read');
      await until(`!!${button('Relay', nav)}`, 'Grant view appears before effective-profile replacement');
      await click('Relay', nav);
      await until(`${output}.includes('old_profile')`, 'Old actor has a visible protected grant');
      await run(`(() => {
        const call = window.desktop.membership;
        window.desktop.membership = async (action, input) => {
          if (action === 'connect') {
            const previous = await call(action, input);
            return { value: { ...previous.value, profileId: 'f'.repeat(64) } };
          }
          if (action === 'relay.operator.access') return new Promise(resolve => { window.completeReboundAccess = resolve; });
          return call(action, input);
        };
        window.refresh(); // Unscoped refresh only: the new effective profile must invalidate the view.
      })()`);
      await until('typeof window.completeReboundAccess === "function"', 'Replacement actor gets a fresh Relay scope check');
      assert.equal(await run(`${output}.includes('old_profile')`), false);
      assert.equal(await run(`!!${button('Relay', nav)}`), false);
      await run('window.completeReboundAccess({ value: null })');
      assert.equal(await run(`!!${button('Relay', nav)}`), false);

      await openFixture(language, 'observe');
      await until(`!!${button('Relay', nav)}`, 'Existing actor can open its observations');
      await click('Relay', nav);
      await until(`${output}.includes(${JSON.stringify(zero)})`, 'Existing actor has a stored observation');
      await run(`(() => {
        const call = window.desktop.membership;
        window.desktop.membership = (action, input) => action === 'relay.operator.access'
          ? new Promise(resolve => { window.completeRenewedAccess = resolve; }) : call(action, input);
        window.refresh({ serverId: '1'.repeat(32) });
      })()`);
      await until('typeof window.completeRenewedAccess === "function"', 'Scoped membership signal requests a new access check');
      assert.equal(await run(`${output}.includes(${JSON.stringify(zero)})`), false);
      assert.equal(await run(`!!${button('Relay', nav)}`), false);
      await run('window.completeRenewedAccess({ value: null })');
      assert.equal(await run(`!!${button('Relay', nav)}`), false);

      await openFixture(language, 'policy');
      await until(`!!${button('Relay', nav)}`, 'Policy-only operator can reach Relay without Community admin');
      assert.equal(await run(`!!${button(word('Роли', 'Roles'), nav)}`), false);
      await click('Relay', nav);
      const policyTab = word('Политика Relay', 'Relay policy');
      await until(`!!${button(policyTab)}`, 'Negotiated policy control is visible');
      await click(policyTab);
      const inherit = `${content} input[type=checkbox]`;
      const amount = `${content} input[type=number]`;
      const previewPolicy = word('Проверить изменение политики Relay', 'Review Relay policy change');
      const confirmPolicy = word('Подтвердить изменение политики Relay', 'Confirm Relay policy change');
      const savedPolicy = word('Политика Relay сохранена.', 'Relay policy saved.');
      await until(`document.querySelector(${JSON.stringify(inherit)})?.checked`, 'First policy view inherits Host ceiling');
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('продлении допусков Relay', 'extending grants'))})`));
      await run(`document.querySelector(${JSON.stringify(inherit)}).click()`);
      const duration = async value => run(`(() => {
        const field = document.querySelector(${JSON.stringify(amount)});
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, ${JSON.stringify(value)});
        field.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await duration('3');
      assert.ok(await run(`${button(previewPolicy)}.disabled`));
      await duration('1');
      await click(previewPolicy);
      await until(`!!${button(confirmPolicy)}`, 'Exact tightening requires explicit confirmation');
      assert.equal(await run("window.relayCalls.some(call => call.action === 'relay.operator.grantPolicy.commit')"), false);
      await click(confirmPolicy);
      await until(`${output}.includes(${JSON.stringify(savedPolicy)})`, 'Confirmed policy change renders success');
      assert.equal(await run("window.relayCalls.find(call => call.action === 'relay.operator.grantPolicy.preview').input.maxGrantLifetimeMs"), 3_600_000);
      assert.deepEqual(await run("Object.keys(window.relayCalls.find(call => call.action === 'relay.operator.grantPolicy.commit').input).sort()"), ['previewId', 'serverId']);
      await until(`!document.querySelector(${JSON.stringify(inherit)})?.checked`, 'Saved tighter policy is shown');
      await run('window.stalePolicy = true');
      await run(`document.querySelector(${JSON.stringify(inherit)}).click()`);
      await click(previewPolicy);
      await until(`!!${button(confirmPolicy)}`, 'Returning to Host cap is a separate confirmation');
      await click(confirmPolicy);
      const stalePolicy = word('Политика Relay изменилась. Проверьте обновлённый срок.', 'Relay policy changed. Review the current lifetime limit.');
      await until(`${output}.includes(${JSON.stringify(stalePolicy)})`, 'Stale head reloads the current policy');
      assert.equal(await run(`${output}.includes(${JSON.stringify(savedPolicy)})`), false);
      assert.equal(await run("window.relayCalls.some(call => call.action === 'relay.operator.list')"), false);

      await openFixture(language, 'invites');
      await until(`!!${button('Relay', nav)}`, 'InvitesManage alone can reach Relay on a Community member');
      await click('Relay', nav);
      const inviteCreate = word('Создать приглашение Relay', 'Create Relay invitation');
      const inviteReview = word('Проверить приглашение', 'Review invitation');
      const createAndCopy = word('Создать и скопировать', 'Create and copy');
      const inviteRevoke = word('Отозвать приглашение Relay', 'Revoke Relay invitation');
      const confirmRevoke = word('Подтвердить отзыв приглашения', 'Confirm invitation revocation');
      await until(`!!${button(inviteCreate)}`, 'Independent invitation inventory loads');
      assert.equal(await run("window.relayCalls.some(call => call.action === 'relay.operator.list')"), false);
      assert.ok(await run(`${output}.includes(${JSON.stringify(word('Срок приглашения истёк', 'Invitation expired'))})`));
      assert.equal(await run(`!!${button(inviteRevoke)}`), false);
      const grantTime = new Date(Date.now() + 192 * 60 * 60 * 1000);
      const localGrantTime = new Date(grantTime.getTime() - grantTime.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
      async function reviewInvitation() {
        await click(inviteCreate);
        await run(`(() => {
          const form = document.querySelector(${JSON.stringify(content)} + ' form');
          const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
          [ '8'.repeat(64), ${JSON.stringify(localTime)}, ${JSON.stringify(localGrantTime)} ].forEach((value, index) => {
            set.call(form.querySelectorAll('input')[index], value);
            form.querySelectorAll('input')[index].dispatchEvent(new Event('input', { bubbles: true }));
          });
        })()`);
        await click(inviteReview);
        await until(`!!${button(createAndCopy)}`, 'Invitation confirmation shows exact bound recipient and expiry');
        assert.ok(await run(`${output}.includes('8'.repeat(64))`));
      }
      await reviewInvitation();
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('invites.commit')).length"), 0);
      await click(createAndCopy);
      const copied = word('Приглашение Relay создано и скопировано.', 'Relay invitation created and copied.');
      await until(`${output}.includes(${JSON.stringify(copied)})`, 'Explicit create copies only after a successful receipt');
      assert.equal(await run('window.invitationCopyCount'), 1);
      assert.deepEqual(await run("Object.keys(window.relayCalls.find(call => call.action.endsWith('invites.commit')).input).sort()"), ['previewId', 'serverId']);
      await until(`!!${button(inviteRevoke)}`, 'Confirmed unused invitation can be revoked');
      await click(inviteRevoke);
      await until(`!!${button(confirmRevoke)}`, 'Revocation requires separate confirmation');
      await click(word('Отмена', 'Cancel'));
      await until("window.relayCalls.some(call => call.action.endsWith('invites.cancel'))", 'Cancelled revocation discards Main preview');
      assert.equal(await run("window.relayCalls.filter(call => call.action.endsWith('invites.commit')).length"), 1);
      await click(inviteRevoke);
      await until(`!!${button(confirmRevoke)}`, 'Revocation can be reviewed again');
      await click(confirmRevoke);
      await until(`${output}.includes(${JSON.stringify(word('Приглашение Relay отозвано.', 'Relay invitation revoked.'))})`, 'Signed revocation receipt shown');
      await until(`!!${button(inviteCreate)}`, 'List becomes available again');
      await run('window.inviteCopyFailure = true');
      await reviewInvitation();
      await click(createAndCopy);
      const copyFailed = word('Приглашение Relay создано, но скопировать его не удалось.', 'The Relay invitation was created, but copying failed.');
      await until(`${output}.includes(${JSON.stringify(copyFailed)})`, 'Durable creation survives a clipboard failure and offers revocation');
      assert.equal(await run('window.invitationCopyCount'), 1);
      await win.loadURL(`${process.env.PAWTALK_UI_TEST_URL}/tests/notifications.html?language=${language}&paw-relay-invitation`);
      await until("!!document.querySelector('.member-rail-settings')", 'Paw settings available with no Community membership');
      assert.equal(await run("document.querySelectorAll('.member-server-list button').length"), 0);
      await run("document.querySelector('.member-rail-settings').click()");
      const pawSettings = 'dialog.settings-modal .settings-nav button';
      await until(`!!${button(word('Основные', 'General'), pawSettings)}`, 'Paw general settings tab appears');
      await click(word('Основные', 'General'), pawSettings);
      await click(word('Открыть узлы', 'Open Relays'), 'dialog.settings-modal button');
      const entry = word('Ввести приглашение Relay', 'Enter Relay invitation');
      const inviteModal = `dialog[aria-label=${JSON.stringify(word('Подключение по приглашению Relay', 'Connect using a Relay invitation'))}]`;
      const enterCode = async () => {
        await until(`!!${button(entry, 'dialog button')}`, 'Paw invitation entry appears');
        await click(entry, 'dialog button');
        await until(`!!document.querySelector(${JSON.stringify(inviteModal + ' textarea')})`, 'Recipient can paste the opaque invitation');
        await run(`document.querySelector(${JSON.stringify(inviteModal + ' textarea')}).value = 'synthetic-private-invite'`);
        assert.equal(await run("window.relayInvitationCalls.filter(call => call.kind === 'apply').length"), 0);
        await click(inviteReview, inviteModal + ' button');
        await until("typeof window.finishRelayInvitationPreview === 'function'", 'Preview is requested explicitly');
        assert.equal(await run(`document.querySelector(${JSON.stringify(inviteModal + ' textarea')}).value`), '');
      };
      await enterCode();
      await run('window.finishRelayInvitationPreview()');
      const dial = word('Подключить Relay', 'Connect Relay');
      await until(`!!${button(dial, inviteModal + ' button')}`, 'Verified display awaits explicit approval');
      const previewText = await run(`document.querySelector(${JSON.stringify(inviteModal)}).textContent`);
      assert.ok(previewText.includes('https://relay.example.test') && previewText.includes('6'.repeat(64)));
      assert.ok(!previewText.includes('synthetic-private-invite') && !previewText.includes('opaque-preview-handle'));
      assert.equal(await run("window.relayInvitationCalls.filter(call => call.kind === 'apply').length"), 0);
      await click(dial, inviteModal + ' button');
      const pendingRoster = word('Актуальность реестра устройств пока не подтверждена.', 'The current device roster still needs confirmation.');
      await until(`document.querySelector(${JSON.stringify(inviteModal)}).textContent.includes(${JSON.stringify(pendingRoster)})`, 'Roster-pending is distinct from active delivery');
      assert.deepEqual(await run("window.relayInvitationCalls.filter(call => call.kind === 'apply')"), [{ kind: 'apply', token: 'opaque-preview-handle' }]);
      await click(word('Закрыть', 'Close'), inviteModal + ' button');
      await until(`!document.querySelector(${JSON.stringify(inviteModal)})`, 'Recipient closes the status');
      await run('window.relayInvitationCalls = []; window.finishRelayInvitationPreview = undefined');
      await enterCode();
      await run('window.clearRelayInvitationPrivacy(); window.finishRelayInvitationPreview()');
      await until(`!document.querySelector(${JSON.stringify(inviteModal)})`, 'Privacy clear destroys prompt before delayed preview arrives');
      assert.ok(!(await run('document.body.textContent')).includes('https://relay.example.test'));
      assert.equal(await run("window.relayInvitationCalls.filter(call => call.kind === 'apply').length"), 0);
      await openFixture(language, 'details');
      await until(`!!${button('Relay', nav)}`, 'Per-profile Relay details are available to the scoped reader');
      await click('Relay', nav);
      const detailsLabel = word('Сведения о профиле Relay', 'Relay profile details');
      await until(`!!${button(detailsLabel)}`, 'Current grant row has detail action');
      assert.equal(await run("window.relayCalls.some(call => call.action.endsWith('.profileDetails'))"), false);
      assert.equal(await run(`!!${button(word('Изменить срок допуска', 'Change grant expiry'))}`), false);
      await click(detailsLabel);
      await until('typeof window.finishProfileStatus === "function"', 'Grant row starts existing ban-status check first');
      assert.equal(await run("window.relayCalls.some(call => call.action.endsWith('.profileDetails'))"), false);
      await run('window.finishProfileStatus()');
      const detailBox = `${content} section[aria-label=${JSON.stringify(detailsLabel)}]`;
      await until(`!!document.querySelector(${JSON.stringify(detailBox)})`, 'Details render after sequential checks');
      const boxes = await run(`[...document.querySelectorAll(${JSON.stringify(detailBox + ' dd')})].map(node => node.textContent.trim())`);
      assert.equal(boxes[0], '0');
      assert.equal(boxes[1], word('Не измерено', 'Not measured'));
      assert.ok(boxes[2] && boxes[2] !== word('Не измерено', 'Not measured'));
      assert.deepEqual(await run("Object.keys(window.relayCalls.find(call => call.action.endsWith('.profileDetails')).input).sort()"), ['pageId', 'profileId', 'serverId']);
      await run(`(() => {
        const field = document.querySelector(${JSON.stringify(content)} + ' input');
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, '7'.repeat(64));
        field.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      assert.equal(await run(`!!document.querySelector(${JSON.stringify(detailBox)})`), false);
      console.log(`PASS Relay operator settings (${language})`);
    }
  } finally { win.destroy(); }
}).then(() => { clearTimeout(watchdog); app.exit(0); }, error => { console.error(error); clearTimeout(watchdog); app.exit(1); });
