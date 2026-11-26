const assert = require('node:assert/strict');
const { app, BrowserWindow } = require('electron');

app.disableHardwareAcceleration();
app.whenReady().then(async () => {
  const win = new BrowserWindow({
    show: false, width: 1080, height: 820,
    webPreferences: { offscreen: true, contextIsolation: true, sandbox: true, backgroundThrottling: false },
  });
  const run = source => win.webContents.executeJavaScript(source, true);
  const main = '.home-friends-profile';
  const profileId = 'a'.repeat(64);
  async function until(source) {
    for (let attempt = 0; attempt < 100; attempt++) {
      if (await run(source)) return;
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    throw new Error(`Timed out waiting for ${source}`);
  }
  async function load(lang, mode = '') {
    await win.loadURL(`${process.env.PAWTALK_UI_TEST_URL}/tests/friends-onboarding.html?lang=${lang}&mode=${mode}&theme=${lang === 'en' ? 'light' : 'dark'}`);
    await until("!!document.querySelector('.home-screen')");
  }
  async function text(selector, expected) {
    await until(`document.querySelector(${JSON.stringify(selector)})?.textContent.trim() === ${JSON.stringify(expected)}`);
  }
  const watchdog = setTimeout(() => app.exit(1), 45000);

  try {
    for (const lang of ['ru', 'en']) {
      const english = lang === 'en';
      await load(lang);
      await text(main + ' h2', english ? 'PawTalk personal profile' : 'Личный профиль PawTalk');
      await text(main + ' [role=status]', english ? 'Loading your personal profile…' : 'Загружаем личный профиль…');
      await until('window.friendsFixture.reads.length === 1');
      const storageBefore = await run('JSON.stringify(Object.entries(localStorage))');
      assert.equal(await run('window.friendsFixture.creates.length'), 0);

      await run("window.friendsFixture.rejectRead(0, 'SECURE_STORAGE_UNAVAILABLE')");
      await text(main + ' [role=alert]', english ? 'Secure storage is unavailable.' : 'Защищённое хранилище недоступно.');
      await text(main + ' button', english ? 'Retry' : 'Повторить');
      await run(`document.querySelector('${main} button').click()`);
      await until('window.friendsFixture.reads.length === 2');
      await run('window.friendsFixture.resolveRead(1, false)');

      await text(main + ' button', english ? 'Create personal profile' : 'Создать личный профиль');
      assert.equal(await run('window.friendsFixture.creates.length'), 0, 'reading or retrying does not create');
      await run(`(() => {
        const button = document.querySelector('${main} button');
        button.focus();
        button.click();
        button.click();
      })()`);
      await text(main + ' button', english ? 'Creating your personal profile…' : 'Создаём личный профиль…');
      assert.equal(await run(`document.querySelector('${main} button').getAttribute('aria-disabled')`), 'true');
      assert.equal(await run('window.friendsFixture.creates.length'), 1, 'pending creation is single-flight');
      await run('window.friendsFixture.rejectCreate(0)');
      await text(main + ' [role=alert]', english ? 'Could not create your personal profile.' : 'Не удалось создать личный профиль.');
      await text(main + ' button', english ? 'Create personal profile' : 'Создать личный профиль');

      await run(`(() => {
        const button = document.querySelector('${main} button');
        button.focus();
        button.click();
      })()`);
      await until('window.friendsFixture.creates.length === 2');
      await run('window.friendsFixture.resolveCreate(1)');
      await until(`document.querySelector('${main} input')?.value === '${profileId}'`);
      assert.deepEqual(await run(`(() => {
        const input = document.querySelector('${main} input');
        return { readOnly: input.readOnly, focused: document.activeElement === input,
          start: input.selectionStart, end: input.selectionEnd };
      })()`), { readOnly: true, focused: true, start: 0, end: 64 },
      'the completed focused action selects the full public ID');

      await text(main + ' button', english ? 'Copy profile ID' : 'Скопировать ID профиля');
      assert.equal(await run('window.friendsFixture.copies.length'), 0, 'creation does not copy');
      await run(`(() => {
        const button = document.querySelector('${main} button');
        button.focus();
        button.click();
        button.click();
      })()`);
      await until(`document.querySelector('${main} button').getAttribute('aria-disabled') === 'true'`);
      assert.deepEqual(await run('window.friendsFixture.copies.map(copy => copy.text)'), [profileId]);
      assert.equal(await run(`!!document.querySelector('${main} [role=status]')`), false,
        'copy success requires completion of the clipboard operation');
      await run('window.friendsFixture.rejectCopy(0)');
      await text(main + ' [role=alert]', english ? 'Could not copy. Select the value and press Ctrl+C.' :
        'Не удалось скопировать. Выделите значение и нажмите Ctrl+C.');
      await run(`document.querySelector('${main} button').click()`);
      await until('window.friendsFixture.copies.length === 2');
      assert.equal(await run('window.friendsFixture.copies[1].text'), profileId);
      await run('window.friendsFixture.resolveCopy(1)');
      await text(main + ' [role=status]', english ? 'Copied to clipboard.' : 'Скопировано в буфер обмена.');
      assert.equal(await run(`document.activeElement === document.querySelector('${main} button')`), true);
      assert.equal(await run('JSON.stringify(Object.entries(localStorage))'), storageBefore);

      await run("document.querySelector('.home-action-join').click(); document.querySelector('.home-action-create').click()");
      await run('window.friendsFixture.setHosting(true)');
      await text('.home-action-create strong', english ? 'My server' : 'Мой сервер');
      await run("document.querySelector('.home-action-create').click()");
      assert.deepEqual(await run('window.friendsFixture.actions'), ['join', 'host', 'manage']);
      await run('window.friendsFixture.setDisabled(true)');
      await until("Array.from(document.querySelectorAll('.home-action')).every(button => button.disabled)");
    }

    await load('en');
    await until('window.friendsFixture.reads.length === 1');
    await run('window.friendsFixture.resolveRead(0, true)');
    await until(`document.querySelector('${main} input')?.value === '${profileId}'`);
    assert.equal(await run('window.friendsFixture.creates.length'), 0, 'an existing profile is only read');
    assert.equal(await run(`document.activeElement === document.querySelector('${main} input')`), false,
      'a read does not move focus');
    assert.equal(await run('window.friendsFixture.copies.length'), 0, 'reading does not copy');

    await load('en', 'no-copy');
    await until('window.friendsFixture.reads.length === 1');
    await run('window.friendsFixture.resolveRead(0, true)');
    await until(`document.querySelector('${main} input')?.value === '${profileId}'`);
    assert.equal(await run(`!!document.querySelector('${main} button')`), false,
      'the profile remains selectable when the clipboard capability is unavailable');

    for (const mode of ['old', 'partial']) {
      await load('en', mode);
      assert.equal(await run(`!!document.querySelector('${main}')`), false, 'older or partial preload is unobtrusive');
      assert.deepEqual(await run('[window.friendsFixture.reads.length, window.friendsFixture.creates.length]'), [0, 0]);
      await run("document.querySelector('.home-action-join').click(); document.querySelector('.home-action-create').click()");
      assert.deepEqual(await run('window.friendsFixture.actions'), ['join', 'host']);
    }
    console.log('PASS mounted PawTalk Home Friends profile onboarding and ID copy in RU/EN with synthetic IPC adapter');
    clearTimeout(watchdog);
    app.exit(0);
  } catch (error) {
    clearTimeout(watchdog);
    console.error(error);
    app.exit(1);
  }
});
