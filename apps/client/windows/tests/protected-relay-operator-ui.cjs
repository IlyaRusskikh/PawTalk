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
      window.relayCalls = [];
      window.desktop.membership = async (action, input) => {
        if (!action.startsWith('relay.operator.')) return saved(action, input);
        window.relayCalls.push({ action, input });
        if (action.endsWith('.access')) return { value: role === 'community' ? null : { canList: role !== 'view' } };
        if (action.endsWith('.list')) return { value: { pageId: 'a'.repeat(32), hasMore: !input.pageId, canEdit: role === 'manage' || role === 'mutate',
          ...(role === 'mutate' && { canReadProfileStatus: true, canMutate: true }), entries: [
          { profileId: profile, grantId: 'grant-1', source: 1, issuedAtMs: now, expiresAtMs: expiry },
          { profileId: 'old_profile', grantId: 'old_grant', source: 2, issuedAtMs: now, expiresAtMs: expiry },
        ] } };
        if (action.endsWith('.previewExpiry')) return { value: { previewId: 'b'.repeat(32), profileId: input.profileId, grantId: input.grantId,
          oldExpiresAtMs: expiry, expiresAtMs: input.expiresAtMs, validUntilMs: now + 45_000 } };
        if (action.endsWith('.commitExpiry')) return { error: { code: 'RELAY_GRANT_CHANGED' } };
        if (action.endsWith('.profileStatus')) return { value: { profileId: input.profileId, banned } };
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
      console.log(`PASS Relay operator settings (${language})`);
    }
  } finally { win.destroy(); }
}).then(() => { clearTimeout(watchdog); app.exit(0); }, error => { console.error(error); clearTimeout(watchdog); app.exit(1); });
