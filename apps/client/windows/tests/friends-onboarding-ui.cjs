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
    win.show();
    win.focus();
    await until("!!document.querySelector('.home-screen')");
    await until('document.hasFocus()');
  }
  async function text(selector, expected) {
    await until(`document.querySelector(${JSON.stringify(selector)})?.textContent.trim() === ${JSON.stringify(expected)}`);
  }
  async function profileButton(label) {
    await run(`[...document.querySelectorAll('${main} button')].find(button => button.textContent.trim() === ${JSON.stringify(label)}).click()`);
  }

  async function checkContactCard(english) {
    const copyLabel = english ? 'Copy contact card' : 'Скопировать карточку контакта';
    const inspectLabel = english ? 'Check contact card' : 'Проверить карточку контакта';
    const proof = '  pawtalk-friends:v1:synthetic-card  ';
    const input = 'dialog textarea';
    const submit = 'dialog button[type=submit]';
    async function setValue(value) {
      await run(`(() => {
        const field = document.querySelector('${input}');
        Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(field, ${JSON.stringify(value)});
        field.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
    }
    async function check() { await run(`document.querySelector('${submit}').click()`); }

    assert.deepEqual(await run('[window.friendsFixture.cardCopies.length, window.friendsFixture.cardChecks.length]'), [0, 0]);
    await profileButton(copyLabel);
    await profileButton(copyLabel);
    await text(main + ' [role=status]', english ? 'Copying contact card…' : 'Копируем карточку контакта…');
    assert.deepEqual(await run('window.friendsFixture.cardCopies.map(copy => copy.profileId)'), [profileId]);
    await run('window.friendsFixture.rejectCardCopy(0)');
    await text(main + ' [role=alert]', english ? 'Could not copy the contact card. Try again.' :
      'Не удалось скопировать карточку контакта. Попробуйте ещё раз.');
    await profileButton(copyLabel);
    await run('window.friendsFixture.resolveCardCopy(1)');
    await text(main + ' [role=status]', english ? 'Copied to clipboard.' : 'Скопировано в буфер обмена.');

    await profileButton(inspectLabel);
    await until(`document.querySelector('dialog[open]') && document.activeElement === document.querySelector('${input}')`);
    assert.equal(await run(`document.querySelector('${input}').value`), '');
    assert.equal(await run(`document.querySelector('${submit}').disabled`), true);
    await setValue('   ');
    assert.equal(await run(`document.querySelector('${submit}').disabled`), true);
    await setValue('a'.repeat(10975));
    await text('dialog [role=alert]', english ? 'The contact card is too long.' : 'Карточка контакта слишком длинная.');
    assert.equal(await run(`document.querySelector('${input}').value`), '', 'an oversized paste is discarded without truncation');
    assert.equal(await run('window.friendsFixture.cardChecks.length'), 0);

    await setValue(proof);
    await check();
    await run("document.querySelector('dialog form').requestSubmit()");
    await text('dialog [role=status]', english ? 'Checking the card’s signature…' : 'Проверяем подпись карточки…');
    assert.deepEqual(await run('window.friendsFixture.cardChecks.map(check => check.text)'), [proof]);
    assert.equal(await run(`document.querySelector('${input}').readOnly`), true);
    await run("window.friendsFixture.resolveCardCheck(0, 'invalid-card')");
    await text('dialog [role=alert]', english ? 'The contact card is invalid.' : 'Карточка контакта недействительна.');
    await check();
    await run("window.friendsFixture.resolveCardCheck(1, 'card-expired')");
    await text('dialog [role=alert]', english ? 'The contact card has expired. Ask for a new card.' :
      'Срок действия карточки контакта истёк. Попросите новую карточку.');
    await check();
    await run('window.friendsFixture.rejectCardCheck(2)');
    await text('dialog [role=alert]', english ? 'Could not check the contact card. Try again.' :
      'Не удалось проверить карточку контакта. Попробуйте ещё раз.');
    await check();
    await run("window.friendsFixture.resolveCardCheck(3, 'verified-card')");
    await text('dialog [role=status]', english ? 'The card’s signature is valid. Compare the profile ID with its owner through another channel.' :
      'Подпись карточки действительна. Сверьте ID профиля с владельцем по другому каналу связи.');
    assert.equal(await run("document.querySelector('dialog input[readonly]').value"), 'b'.repeat(64));
    assert.equal(await run(`document.querySelector('${input}').value`), '');

    await setValue(proof);
    assert.equal(await run("!!document.querySelector('dialog input[readonly]')"), false, 'a changed draft clears the old preview');
    await check();
    await run("document.querySelector('dialog').dispatchEvent(new Event('cancel', { cancelable: true }))");
    await until(`!document.querySelector('dialog') && document.activeElement.textContent.trim() === ${JSON.stringify(inspectLabel)}`);
    await profileButton(inspectLabel);
    await until(`document.querySelector('dialog[open]') && document.activeElement === document.querySelector('${input}')`);
    await run("window.friendsFixture.resolveCardCheck(4, 'verified-card')");
    assert.equal(await run("!!document.querySelector('dialog input[readonly]')"), false, 'late result stays with the closed dialog');
    assert.equal(await run(`document.querySelector('${input}').value`), '');
    await run("document.querySelector('dialog .modal-actions button[type=button]').click()");
    await until("!document.querySelector('dialog')");
  }
  const watchdog = setTimeout(() => app.exit(1), 45000);

  try {
    for (const lang of ['ru', 'en']) {
      const english = lang === 'en';
      await load(lang);
      await until('window.friendsFixture.reads.length === 1');
      await run("window.friendsFixture.rejectRead(0, 'FRIENDS_DPAPI_VERSION')");
      await text(main + ' [role=alert]', english ? 'This PawTalk version cannot read the protected personal profile format. Update the app.' :
        'Формат защищённого личного профиля не поддерживается этой версией PawTalk. Обновите приложение.');
      assert.equal(await run(`!!document.querySelector('${main} button')`), false, 'unsupported format has no futile retry');
      await load(lang);
      await until('window.friendsFixture.reads.length === 1');
      await run("window.friendsFixture.rejectRead(0, 'FRIENDS_DPAPI_CORRUPT')");
      await text(main + ' [role=alert]', english ? 'The protected personal profile could not be opened. Your data was kept; use recovery support.' :
        'Не удалось открыть защищённый личный профиль. Данные сохранены; обратитесь к восстановлению.');
      assert.equal(await run(`!!document.querySelector('${main} button')`), false, 'damaged record has no futile retry');
      await load(lang);
      await text(main + ' h1', english ? 'PawTalk personal profile' : 'Личный профиль PawTalk');
      await text(main + ' [role=status]', english ? 'Loading your personal profile…' : 'Загружаем личный профиль…');
      await until('window.friendsFixture.reads.length === 1');
      const storageBefore = await run('JSON.stringify(Object.entries(localStorage))');
      assert.equal(await run('window.friendsFixture.creates.length'), 0);

      await run("window.friendsFixture.rejectRead(0, 'SECURE_STORAGE_UNAVAILABLE')");
      await text(main + ' [role=alert]', english ? 'Personal profile protection is unavailable on this device. Try again after repairing the app.' :
        'Защита личного профиля недоступна на этом устройстве. Повторите после восстановления приложения.');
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
      await checkContactCard(english);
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
    console.log('PASS mounted PawTalk Home Friends onboarding, ID copy and contact-card copy/preview in RU/EN with synthetic IPC');
    clearTimeout(watchdog);
    app.exit(0);
  } catch (error) {
    clearTimeout(watchdog);
    console.error(error);
    app.exit(1);
  }
});
