const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { app, session, clipboard, ClipboardItem, dialog, powerMonitor } = require('electron');
const fullScreenCapture = process.env.PAWTALK_TEST_SCREEN_CAPTURE === '1';
const friendsNavigationCapture = process.env.PAWTALK_TEST_SCREEN_CAPTURE === 'friends-navigation';
app.setPath('userData', path.join(process.env.PAWTALK_APP_TEST_DIR, 'profile'));
app.commandLine.appendSwitch('use-fake-device-for-media-stream');
if (!fullScreenCapture && !friendsNavigationCapture) app.commandLine.appendSwitch('use-fake-ui-for-media-stream');
delete process.env.PAWTALK_DEV_URL;
const NativeWebSocket=global.WebSocket,chatSockets=[],memberReads=[];
const {MembershipClient}=require('../electron/membership-client.cjs'),fetchJSON=MembershipClient.prototype.fetchJSON;
let observedClient;MembershipClient.prototype.fetchJSON=function(base,path,input){observedClient??=this;if(this===observedClient)memberReads.push(path);return fetchJSON.call(this,base,path,input);};
global.WebSocket=class extends NativeWebSocket{constructor(...args){super(...args);chatSockets.push(this);}};
let testWindow, snapshotInvalidations=0;
app.on('browser-window-created', (_event, window) => {
  if (testWindow) return; testWindow = window;
  const send=window.webContents.send;
  window.webContents.send=function(channel,event,...args){
    if ((channel==='membership-server-event'&&event.type!=='chat')||channel==='membership-live-status') snapshotInvalidations++;
    return send.call(this,channel,event,...args);
  };
  window.webContents.on('console-message', event => { if (event.level === 'error') console.error('renderer:', event.message); });
  window.webContents.once('did-finish-load', () => { void test(window).then(() => app.exit(0)).catch(error => { console.error(error.stack); app.exit(1); }); });
});
require('../electron/main.cjs');
app.on('certificate-error', (_event, contents, url, error) => console.error('TLS signal', contents?.id, testWindow?.webContents.id, new URL(url).pathname, error));
app.whenReady().then(()=>session.defaultSession.webRequest.onErrorOccurred(details=>console.error('network error',new URL(details.url).pathname,details.error)));
async function test(window) {
  const originalClipboard=await require('../scripts/clipboard-snapshot.cjs').snapshotClipboard(clipboard,ClipboardItem);
  const saveDialog=dialog.showSaveDialog;
  try {
  const fixture = JSON.parse(await fs.readFile(process.env.PAWTALK_APP_TEST_INPUT, 'utf8'));
  const run = async code => {
    try { return await window.webContents.executeJavaScript(code, true); }
    catch (error) { throw new Error('Renderer command failed: ' + code.slice(0, 200), { cause: error }); }
  };
  const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
  async function until(code, label) { for (let count = 0; count < 160; count++) { if (await run(code)) return; await wait(100); } throw Error(label + ': ' + await run('document.body.innerText.slice(-2200)')); }
  const set = (selector, value) => run(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});if(!e)throw Error('missing input');Object.getOwnPropertyDescriptor(e instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  async function openServerAction(label) {
    await run("document.querySelector('.member-server-actions').click()");
    await until("!!document.querySelector('.member-server-actions-modal[open]')", 'server actions');
    await run(`[...document.querySelectorAll('.member-server-actions-modal button')].find(b=>b.textContent===${JSON.stringify(label)}).click()`);
  }
  async function openPersonalProfile() {
    await run("document.querySelector('.member-home').click()");
    await until("document.querySelector('.member-home')?.getAttribute('aria-current')==='page' && !!document.querySelector('.friends-nav-profile')", 'Paw workspace and personal profile action');
    assert.equal(await run("document.querySelector('.member-server-list [aria-current]')"), null);
    await run("document.querySelector('.friends-nav-profile').click()");
    await until("document.querySelector('.friends-nav-profile')?.getAttribute('aria-current')==='page'", 'profile page selected');
    assert.equal(await run("document.activeElement.id"), 'home-friends-title');
    assert.equal(await run("document.activeElement.textContent"), 'Личный профиль PawTalk');
  }
  // The smoke app starts hidden. Paw reveals its workspace only in the foreground.
  window.show();
  window.focus();
  window.webContents.focus();
  await until("!!document.querySelector('.friends-nav-friends[aria-current=page]')", 'first Paw visit opens Friends');
  window.hide();
  const secondEnv={...process.env};delete secondEnv.ELECTRON_RUN_AS_NODE;
  const second=require('node:child_process').spawn(process.execPath,[path.join(__dirname,'second-instance-native.cjs'),'--smoke'],{env:secondEnv,windowsHide:true,stdio:'ignore'});
  await new Promise((resolve,reject)=>{const timer=setTimeout(()=>{second.kill();reject(Error('second instance did not exit'));},10000);second.once('error',error=>{clearTimeout(timer);reject(error);});second.once('exit',code=>{clearTimeout(timer);if(code===0)resolve();else reject(Error('second instance exit '+code));});});
  assert.equal(window.isVisible(),true,'manual relaunch restores the existing hidden window');
  assert.equal(require('electron').BrowserWindow.getAllWindows().length,1,'manual relaunch does not create another window');window.hide();
  console.log('PASS actual second Electron process exits and restores the original hidden Client window');
  // The relaunch check intentionally hides the window again. Restore real
  // foreground access before testing Paw, whose protected view now waits for
  // document focus instead of showing an identity in a hidden renderer.
  window.show(); window.focus(); window.webContents.focus();
  await until('document.hasFocus()', 'native Paw smoke regains foreground access');
  if(await run("!!document.querySelector('.onboarding-progress')")){
    assert.equal(await run("getComputedStyle(document.querySelector('dialog .form-fields')).gap"),'20px');
    await set('dialog input[maxlength="32"]','QA first run');
    await run("[...document.querySelectorAll('.onboarding-actions button')].find(e=>e.textContent==='Далее').click()");
    await until("document.querySelector('.onboarding-progress').innerText.includes('Шаг 2')",'wizard avatar');
    await run("[...document.querySelectorAll('.onboarding-actions button')].find(e=>e.textContent==='Назад').click()");
    await until("!!document.querySelector('dialog input[maxlength=\"32\"]')",'wizard back');
    assert.equal(await run("document.querySelector('dialog input[maxlength=\"32\"]').value"),'QA first run');
    await run("[...document.querySelectorAll('.onboarding-actions button')].find(e=>e.textContent==='Далее').click()");
    await until("document.querySelector('.onboarding-progress').innerText.includes('Шаг 2')",'wizard avatar again');
    await run("[...document.querySelectorAll('.onboarding-actions button')].find(e=>e.textContent==='Далее').click()");
    await until("document.querySelector('.onboarding-progress').innerText.includes('Шаг 3')",'wizard audio');
    const centers=await run("[...document.querySelectorAll('.onboarding-actions button')].map(e=>{const r=e.getBoundingClientRect();return r.y+r.height/2})");
    assert.ok(Math.max(...centers)-Math.min(...centers)<1);
    await run("[...document.querySelectorAll('.onboarding-actions button')].find(e=>e.textContent==='Готово').click()");
    await until("!document.querySelector('dialog')",'wizard done');
    assert.equal(await run("localStorage.getItem('pawtalk.onboarding')"),'done');
  }
  assert.equal(await run("[...document.querySelectorAll('.member-home-navigation button')].some(e=>e.textContent==='Связать устройства')"),false,'linking is server-local');
  await run("document.querySelector('.member-rail-settings').click()");await set('dialog input[maxlength="32"]','QA admin');
  await run("document.querySelector('dialog .modal-actions .primary').click()");
  await run("document.querySelector('#settings-tab-appearance').click()");await set('dialog input[type="range"][max="24"]','24');
  await run("document.querySelector('dialog .modal-heading button').click()");
  assert.ok(await run("parseFloat(getComputedStyle(document.querySelector('.home-friends-profile')).borderTopLeftRadius)>10"),'Friends card honors maximum rounding');
  await openPersonalProfile();
  await until("[...document.querySelectorAll('.home-friends-profile button')].some(b=>b.textContent==='Создать личный профиль')", 'profile setup is available');
  await run("(() => { const b=document.querySelector('.home-friends-profile button'); b.focus(); b.click(); })()");
  await until("/^[a-f0-9]{64}$/.test(document.querySelector('.home-friends-profile input')?.value ?? '')", 'created Friends identity is shown on its card');
  assert.equal(await run("window.desktop.getFriendsIdentity().then(i=>i.profileId)"), await run("document.querySelector('.home-friends-profile input').value"));
  await run("document.querySelector('.friends-nav-friends').click()");
  await until("[...document.querySelectorAll('.home-friends-profile button')].some(b=>b.textContent==='Личные диалоги')", 'Friends page offers protected history');
  assert.equal(await run("document.activeElement.id"), 'home-friends-title');
  assert.equal(await run("!!document.querySelector('.home-friends-profile input')"), false, 'profile card only appears on its page');
  await run("document.querySelector('.friends-nav-requests').click()");
  await until("document.querySelector('.friends-nav-requests')?.getAttribute('aria-current')==='page'", 'Paw opens Requests');
  assert.equal(await run("document.activeElement.textContent"), 'Запросы');
  assert.equal(await run("!!document.querySelector('.friends-conversations')"), false);
  await run("document.querySelector('.friends-nav-friends').click()");
  await openServerAction('Присоединиться к серверу');
  await until("!!document.querySelector('dialog form input')", 'Home action opens the existing join dialog');
  await run("document.querySelector('dialog .modal-heading button').click()");
  await openServerAction('Создать сервер');
  await until("document.querySelector('dialog .modal-heading')?.textContent.includes('Создать комнату')", 'Home action opens the existing create dialog');
  await run("document.querySelector('dialog .modal-heading button').click()");
  await until("!document.querySelector('dialog')", 'Home dialogs close without submitting');
  await openServerAction('Присоединиться к серверу');
  assert.equal(await run("document.querySelectorAll('dialog input').length"),1,'joining cannot edit the profile name');
  assert.equal(await run("document.querySelectorAll('dialog textarea').length"),0,'invitation is single-line');
  assert.equal(await run("(()=>{const input=document.querySelector('dialog input').getBoundingClientRect(),button=document.querySelector('dialog form button').getBoundingClientRect();return Math.abs(input.bottom-button.bottom)<1&&document.querySelector('dialog').getBoundingClientRect().width<=560})()"),true,'compact join aligns input and action');
  await set('dialog input',fixture.address);
  assert.equal(await run("getComputedStyle(document.querySelector('dialog .form-fields')).gap"),'20px','shared form geometry');
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("!!document.querySelector('.member-roster') && !!document.querySelector('.member-composer')", 'chat-only join');
  assert.equal(await run("document.querySelectorAll('.member-channel').length"), 2);
  assert.equal(await run("document.querySelector('.member-chat').getBoundingClientRect().height>200"), true, 'chat visible without voice');
  assert.equal(await run("!!document.querySelector('.member-audio-buttons .person-network')"), false, 'chat-only does not join voice');
  const artwork=await run("(()=>{const c=document.createElement('canvas');c.width=c.height=128;const ctx=c.getContext('2d',{alpha:false});let seed=12345;for(let y=0;y<128;y+=2)for(let x=0;x<128;x+=2){seed=(Math.imul(seed,1664525)+1013904223)>>>0;ctx.fillStyle='rgb('+(seed&255)+','+((seed>>>8)&255)+','+((seed>>>16)&255)+')';ctx.fillRect(x,y,2,2);}for(const q of [.6,.4,.2,.1,.05]){const value=c.toDataURL('image/webp',q);if(value.length<=12000&&value.length>4096)return value;}throw Error('Could not create realistic artwork fixture');})()");
  const artState=await run(`window.desktop.membership('state',{serverId:${JSON.stringify(fixture.serverId)}})`);
  const savedArtwork=await run(`window.desktop.membership('server.avatar',{serverId:${JSON.stringify(fixture.serverId)},avatar:${JSON.stringify(artwork)},expectedRevision:${artState.value.avatarRevision}})`);
  assert.equal(savedArtwork.error,undefined,'realistic encrypted WebP avatar passes the artwork limit');
  assert.equal(savedArtwork.value.avatar,artwork,'shared avatar decrypts after real IPC/Go round trip');
  await run("window.__chatEvents=[];window.desktop.onMembershipChatChanged(e=>window.__chatEvents.push(e));true;");
  await until("(async()=>{const r=await window.desktop.membership('connect',{serverId:'"+fixture.serverId+"'});return r.value?.eventsLive})()",'actual pinned server WebSocket connects');
  assert.equal(chatSockets.filter(socket=>socket.url.endsWith('/api/v2/events/messages')&&socket.readyState===1).length,1,'one server-wide socket handles the active chat and notifications');
  await run("window.__chatEvents=[]");
  const liveState=await run(`window.desktop.membership('state',{serverId:${JSON.stringify(fixture.serverId)}})`),liveChannel=liveState.value.channels.find(c=>c.kind==='text').id;
  const liveStart=Date.now();await run(`window.desktop.membership('send',{serverId:${JSON.stringify(fixture.serverId)},channelId:${JSON.stringify(liveChannel)},content:{text:'Synthetic WebSocket arrival'}})`);
  await until("window.__chatEvents.length>0&&document.querySelector('.member-history').innerText.includes('Synthetic WebSocket arrival')",'WebSocket delivers new message');assert.ok(Date.now()-liveStart<2500,'active chat delivery avoids the 3.5 second polling interval');
  console.log('PASS active chat WebSocket arrival: '+(Date.now()-liveStart)+' ms');
  const connect=`window.desktop.membership('connect',{serverId:${JSON.stringify(fixture.serverId)}})`;
  let measuredCache=false;
  for(let attempt=0;attempt<5&&!measuredCache;attempt++){
    // A server state event can invalidate the snapshot independently of these reads.
    const invalidations=snapshotInvalidations;
    if(!(await run(connect)).value?.eventsLive||snapshotInvalidations!==invalidations)continue;
    const beforeCachedReads=memberReads.length;
    const healthy=await run(`(async()=>{for(let i=0;i<10;i++)if(!(await ${connect}).value?.eventsLive)return false;return true;})()`);
    if(!healthy||snapshotInvalidations!==invalidations)continue;
    assert.deepEqual(memberReads.slice(beforeCachedReads).filter(path=>path==='/api/v2/state'),[],'healthy server stream reuses snapshots instead of repeated state HTTP reads');
    measuredCache=true;
  }
  assert.ok(measuredCache,'expected ten local refreshes during an uninterrupted live snapshot');
  console.log('PASS ten local refreshes issue zero server state requests');
  const beforeAppend=memberReads.length;
  await run(`window.desktop.membership('send',{serverId:${JSON.stringify(fixture.serverId)},channelId:${JSON.stringify(liveChannel)},content:{text:'Synthetic incremental append'}})`);
  await until("document.querySelector('.member-history').innerText.includes('Synthetic incremental append')",'incremental stream append');
  const historyReads=memberReads.slice(beforeAppend).filter(path=>path.includes('/messages?')).map(path=>new URL(path,'https://fixture.invalid').searchParams);
  assert.equal(historyReads.length,0,'receiver gets message contents via WS without any history HTTP request: '+historyReads.map(q=>q.toString()).join(' | '));
  console.log('PASS incoming chat contents use WS with zero history HTTP requests');
  await set('.member-composer textarea', '**Synthetic encrypted message**');
  await run("document.querySelector('.member-composer').requestSubmit()");
  await until("!document.querySelector('.member-composer textarea').readOnly&&[...document.querySelectorAll('.member-message')].some(row=>row.querySelector('.member-message-text')?.textContent.trim()==='Synthetic encrypted message'&&row.querySelector('button[aria-label=\"Редактировать\"]'))", 'encrypted message confirmed, with server-backed actions');
  await run("[...document.querySelectorAll('.member-message')].find(row=>row.querySelector('.member-message-text')?.textContent.trim()==='Synthetic encrypted message').querySelector('button[aria-label=\"Редактировать\"]').click()");
  await run("document.querySelector('.chat-inline-edit').requestSubmit()");
  await until("!document.querySelector('.chat-inline-edit')",'unchanged edit closes');
  assert.equal(await run("[...document.querySelectorAll('.member-message')].find(row=>row.querySelector('.member-message-text')?.textContent.trim()==='Synthetic encrypted message').textContent.includes('изменено')"),false,'unchanged edit preserves original');
  await run("[...document.querySelectorAll('.member-message')].find(row=>row.querySelector('.member-message-text')?.textContent.trim()==='Synthetic encrypted message').querySelector('button[aria-label=\"Ответить\"]').click()");
  await set('.member-composer textarea','Synthetic reply');await run("document.querySelector('.member-composer').requestSubmit()");
  // The reply row can render before the authenticated original lookup finishes.
  await until("document.querySelector('.chat-reply-quote')?.title.includes('Synthetic')",'encrypted reply and original formatting roundtrip');
  assert.equal(await run("document.querySelector('.chat-reply-quote')?.textContent.trim()"),'Synthetic encrypted message','the reply shows a quote without the author name');
  await run("[...document.querySelectorAll('.member-message')].find(row=>row.querySelector('.member-message-text')?.textContent.trim()==='Synthetic encrypted message').querySelector('button[aria-label=\"Редактировать\"]').click()");
  await set('.chat-inline-edit textarea','**Synthetic updated message**');
  await run("document.querySelector('.chat-inline-edit').requestSubmit()");
  await until("document.querySelector('.member-reply')?.title.includes('Synthetic updated message')&&!document.querySelector('.chat-inline-edit')",'reply reflects original edit');
  await run("document.querySelector('.member-reply').click()");
  await until("!!document.querySelector('.chat-message-target')",'reply scroll highlights original');
  await run("[...document.querySelectorAll('.chat-jump')].find(e=>e.textContent.includes('К новым сообщениям'))?.click()");


  await run("(async()=>{const canvas=document.createElement('canvas');canvas.width=80;canvas.height=50;const c=canvas.getContext('2d');c.fillStyle='#8066ee';c.fillRect(0,0,80,50);const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/png'));window.__originalImage=Array.from(new Uint8Array(await blob.arrayBuffer()));const data=new DataTransfer();data.items.add(new File([blob],'synthetic.png',{type:'image/png'}));document.querySelector('.member-composer').dispatchEvent(new ClipboardEvent('paste',{bubbles:true,cancelable:true,clipboardData:data}));})()");
  await until("document.querySelector('.member-compose-context')?.innerText.includes('synthetic.png')",'image paste');
  await run("document.querySelector('.member-composer').requestSubmit()");
  await until("!!document.querySelector('.chat-photo-card .chat-video-open img')",'encrypted image preview loads');
  await run("document.querySelector('.chat-photo-card .chat-video-open').click()");
  await until("document.querySelector('dialog .photo-viewer-image')?.naturalWidth === 80",'original image opens in the viewer');
  assert.ok(await run("(()=>{const toolbar=document.querySelector('.photo-zoom-toolbar').getBoundingClientRect(),viewer=document.querySelector('.photo-viewer').getBoundingClientRect();return viewer.bottom-toolbar.bottom<20})()"),'photo tools share a single compact bottom row');
  assert.ok(await run("(()=>{const b=document.querySelector('.video-viewer-actions button[aria-label=\"Скачать оригинал\"]'),r=b.getBoundingClientRect();return b.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))})()"),'photo toolbar is not covered by the fullscreen footer');
  const savedImage=path.join(process.env.PAWTALK_APP_TEST_DIR,'synthetic-saved.png');dialog.showSaveDialog=async()=>({canceled:false,filePath:savedImage});
  await run("document.querySelector('.video-viewer-actions [aria-label=\"Скачать оригинал\"]').click()");
  await until("document.querySelector('.viewer-image-status')?.innerText.includes('сохранено')",'native image save');
  assert.deepEqual(await fs.readFile(savedImage), Buffer.from(await run('window.__originalImage')), 'native save writes the original photo bytes');
  await clipboard.write([]);
  await run("document.querySelector('.video-viewer-actions [aria-label=\"Копировать изображение\"]').click()");
  await until("document.querySelector('.viewer-image-status')?.innerText.includes('скопировано')",'native image clipboard');
  assert.ok((await clipboard.read()).some(item=>item.types.includes('image/png')));
  await run("document.querySelector('dialog.image-viewer [aria-label=\"Закрыть\"]').click()");
  console.log('PASS original encrypted photo is saved through the native dialog and copied to the Windows clipboard');
  await run("document.querySelector('.member-server-list button').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:45,clientY:120}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(item=>item.textContent==='Пригласить участников').click()");
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("document.querySelector('.member-invite-notice')?.textContent.includes('Ссылка скопирована')",'invitation copied on creation');
  assert.equal(await run("document.querySelector('dialog textarea')"),null,'invitation secret is not displayed');
  assert.ok((await clipboard.read()).some(item=>item.types.includes('text/plain')));
  await run("document.querySelector('dialog .modal-heading button').click()");
  // A failed unread fetch must retry without requiring another new message.
  const created=await run(`window.desktop.membership('channel.create',{serverId:${JSON.stringify(fixture.serverId)},kind:'text',name:'QA unread'})`);
  assert.ok(created.value.id);
  const invitation=await run(`window.desktop.membership('invite',{serverId:${JSON.stringify(fixture.serverId)},kind:'single'})`);
  const guest=require('./membership-electron-client.cjs').createClient(path.join(process.env.PAWTALK_APP_TEST_DIR,'unread-guest'));
  await guest.join(invitation.value,'Synthetic unread guest','Synthetic laptop');
  await run("document.querySelector('.member-server-list button').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:45,clientY:120}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent==='Переименовать сервер').click()");
  await set('dialog input[maxlength="64"]','Synthetic renamed server');
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("document.querySelector('.member-server-title strong').textContent==='Synthetic renamed server'&&!document.querySelector('dialog[open]')",'administrator renames server');
  assert.equal((await guest.state(fixture.serverId)).name,'Synthetic renamed server','other member sees shared name');
  assert.equal((await guest.registry())[0].name,'Synthetic renamed server','other device caches shared name');
  await assert.rejects(guest.request(fixture.serverId,'/api/v2/server','PATCH',{name:'Forbidden rename',expectedName:'Synthetic renamed server',requestId:'9'.repeat(32)}),{code:'FORBIDDEN'});
  await until("document.querySelector('.member-server-list button').getAttribute('aria-label').startsWith('Synthetic renamed server')",'server rail uses shared name');
  // The intervening join and rename can cause a legitimate stream catch-up.
  // Measure push-only delivery only after the pinned event stream is live again.
  await until(`(async()=>{const r=await window.desktop.membership('connect',{serverId:${JSON.stringify(fixture.serverId)}});return r.value?.eventsLive})()`,
    'event stream live before peer delivery');
  await until("document.querySelector('.member-history')?.getAttribute('aria-busy')==='false'",'history ready before peer delivery');
  const beforePeer=memberReads.length,peerSent=await guest.send(fixture.serverId,liveChannel,{text:'Peer live envelope'});
  await until("document.querySelector('.member-history').innerText.includes('Peer live envelope')",'peer contents delivered');
  assert.deepEqual(memberReads.slice(beforePeer).filter(p=>p.includes('/messages?')),[],'peer delivery does not make receiver history requests');
  let peerOriginal=(await guest.messages(fixture.serverId,liveChannel,{ids:[peerSent.id],limit:1})).messages[0];const beforePeerEdit=memberReads.length;
  await guest.send(fixture.serverId,liveChannel,{text:'Peer live edited'},peerOriginal);
  await until("document.querySelector('.member-history').innerText.includes('Peer live edited')&&!document.querySelector('.member-history').innerText.includes('Peer live envelope')",'peer edit delivered');
  assert.equal(memberReads.slice(beforePeerEdit).filter(p=>p.includes('/messages?')).length,0,'peer edits do not fetch history');
  const beforePeerDelete=memberReads.length;await guest.request(fixture.serverId,'/api/v2/messages/'+peerSent.id,'DELETE',{requestId:'8'.repeat(32)});
  await until("!document.querySelector('.member-history').innerText.includes('Peer live edited')",'peer deletion delivered');
  assert.equal(memberReads.slice(beforePeerDelete).filter(p=>p.includes('/messages?')).length,0,'peer deletions do not fetch history');
  const beforeBurst=memberReads.length;await Promise.all(Array.from({length:4},(_,i)=>guest.send(fixture.serverId,liveChannel,{text:'Burst envelope '+i})));
  await until("Array.from({length:4},(_,i)=>'Burst envelope '+i).every(text=>document.querySelector('.member-history').innerText.includes(text))",'concurrent deliveries retain every message');
  assert.equal(memberReads.slice(beforeBurst).filter(p=>p.includes('/messages?')).length,0,'healthy concurrent push delivery needs no history fetch');
  const beforeLarge=memberReads.length;await guest.send(fixture.serverId,liveChannel,{text:'Large live body '+ 'Ж'.repeat(1800)});
  await until("document.querySelector('.member-history').innerText.includes('Large live body')",'large encrypted envelope delivered');
  assert.equal(memberReads.slice(beforeLarge).filter(p=>p.includes('/messages?')).length,0,'large payload crosses the pinned WS bridge without HTTP');
  console.log('PASS peer create/edit/delete, concurrent burst and large encrypted payload: zero receiver history HTTP');
  await new Promise(resolve=>setTimeout(resolve,1100)); // The preceding burst deliberately fills the message rate window.
  const checklistItem='c'.repeat(32),checklistMessage=await guest.send(fixture.serverId,liveChannel,{text:'WS checklist QA',checklist:{everyone:true,items:[{id:checklistItem,text:'Peer checked item'}]}});
  await until("!!document.querySelector('.chat-checklist input')&&!document.querySelector('.chat-checklist input').disabled",'peer checklist initial snapshot');
  const beforeCheck=memberReads.length,checkedAt=Date.now();
  await guest.request(fixture.serverId,'/api/v2/messages/'+checklistMessage.id+'/checklist','PUT',{item:checklistItem,checked:true,requestId:'d'.repeat(32)});
  await until("document.querySelector('.chat-checklist input').checked",'peer checklist pushed over WS');
  assert.equal(memberReads.slice(beforeCheck).filter(p=>p.includes('/checklist')||p.includes('/messages?')).length,0,'checklist push needs zero state/history HTTP requests');
  console.log('PASS peer checklist WebSocket update: '+(Date.now()-checkedAt)+' ms, zero receiver HTTP');
  await guest.request(fixture.serverId,'/api/v2/messages/'+checklistMessage.id,'DELETE',{requestId:'e'.repeat(32)});
  await until("!document.querySelector('.chat-checklist')",'checklist deletion delivered');
  const posterURI=await run("(()=>{const c=document.createElement('canvas');c.width=32;c.height=18;const ctx=c.getContext('2d');ctx.fillStyle='green';ctx.fillRect(0,0,32,18);return c.toDataURL('image/png')})()");
  const posterBytes=Buffer.from(posterURI.split(',')[1],'base64'),videoBytes=Uint8Array.from([0x1a,0x45,0xdf,0xa3,1,2,3,4]),gallery=[];
  for(let i=0;i<2;i++){
    const video=await guest.uploadFile(fixture.serverId,liveChannel,videoBytes,'video/webm'),poster=await guest.uploadImage(fixture.serverId,liveChannel,posterBytes,'image/png');
    gallery.push({...video,poster,name:'Synthetic gallery '+i+'.webm',size:videoBytes.length});
  }
  const beforeGallery=memberReads.length;
  const galleryMessage=await guest.send(fixture.serverId,liveChannel,{text:'Encrypted gallery QA',files:gallery});
  await until("document.querySelectorAll('.chat-video-card .video-poster img').length===2&&[...document.querySelectorAll('.chat-video-card .video-poster img')].every(i=>i.naturalWidth===32)",'peer decrypts both saved video posters');
  assert.equal(memberReads.slice(beforeGallery).filter(p=>p.includes('/messages?')).length,0,'gallery arrives via WS without fetching chat history');
  assert.deepEqual(new Uint8Array(await guest.file(fixture.serverId,liveChannel,gallery[0].id)),videoBytes,'original video bytes survive encryption and upload');
  await run("document.querySelector('.chat-video-card .chat-video-open').click()");
  await until("!!document.querySelector('.video-viewer')",'main-process video viewer');
  await run("document.querySelector('.video-viewer-footer > button:last-child').click()");
  await until("document.fullscreenElement?.classList.contains('video-viewer')",'main-process permission allows custom viewer fullscreen');
  assert.equal(window.isFullScreen(),true,'actual app window enters native fullscreen');
  await run("document.exitFullscreen()");
  await run("document.querySelector('.video-viewer-header button[aria-label=\"Закрыть\"]').click()");
  await until("!document.querySelector('.video-dialog')",'viewer closes after native fullscreen');
  console.log('PASS encrypted gallery over actual TLS/WS: two saved posters decoded by receiver, original video bytes preserved');
  await guest.request(fixture.serverId,'/api/v2/messages/'+galleryMessage.id,'DELETE',{requestId:'a'.repeat(32)});
  await until("!document.querySelector('.chat-video-card')",'gallery deletion delivered');
  const readGeneral=(await guest.state(fixture.serverId)).channels.find(c=>c.id===liveChannel).lastMessageId;
  await run(`localStorage.setItem(${JSON.stringify('pawtalk.v2.read.'+fixture.serverId+'.'+liveChannel)},${JSON.stringify(String(readGeneral))})`);
  await new Promise(resolve=>setTimeout(resolve,1100));
  const Client=require('../electron/membership-client.cjs').MembershipClient,originalMessages=Client.prototype.messages;let unreadFailed=false;
  Client.prototype.messages=async function(serverId,channelId,options){if(channelId===created.value.id&&options?.limit===1&&!unreadFailed){unreadFailed=true;throw Object.assign(Error('Synthetic one-time unread failure'),{code:'CONNECTION_FAILED'});}return originalMessages.call(this,serverId,channelId,options);};
  try{
    await guest.send(fixture.serverId,created.value.id,{text:'Synthetic unread retry fixture'});
    await until("[...document.querySelectorAll('.member-channel')].some(e=>e.textContent.includes('QA unread')&&e.querySelector('.member-channel-count')?.textContent==='1')",'unread retries after one failed fetch');
    assert.equal(unreadFailed,false,'live unread updates do not fetch history');
    console.log('PASS background unread counts use WS without HTTP');
    // Keep reconnect and its HTTP catchup after the healthy stream measurements.
    await run('window.__chatEvents=[]');
    const disconnected=chatSockets.find(socket=>socket.url.endsWith('/api/v2/events/messages')&&socket.readyState===1);
    assert.ok(disconnected,'healthy socket before forced reconnect');
    const closed=new Promise(resolve=>disconnected.addEventListener('close',resolve,{once:true}));
    disconnected.close();
    await closed;
    const catchup=await guest.send(fixture.serverId,liveChannel,{text:'Synthetic WebSocket reconnect catchup'});
    await guest.send(fixture.serverId,created.value.id,{text:'Synthetic fallback unread retry'});
    await until(`window.__chatEvents.some(e=>e.channelId===${JSON.stringify(liveChannel)}&&!e.delivery)&&document.querySelector('.member-history').innerText.includes('Synthetic WebSocket reconnect catchup')`,'reconnected WebSocket catches missed messages');
    await until(`(async()=>{const {value}=await ${connect};return value?.eventsLive;})()`,'replacement WebSocket is live');
    assert.ok(chatSockets.some(socket=>socket!==disconnected&&socket.url.endsWith('/api/v2/events/messages')&&socket.readyState===1),'new event socket replaced the disconnected one');
    console.log('PASS active chat reconnect and missed-message catchup');
    await run(`localStorage.setItem(${JSON.stringify('pawtalk.v2.read.'+fixture.serverId+'.'+liveChannel)},${JSON.stringify(String(catchup.id))})`);
    await until("[...document.querySelectorAll('.member-channel')].some(e=>e.textContent.includes('QA unread')&&e.querySelector('.member-channel-count')?.textContent==='2')",'fallback unread retries after a failed HTTP read');
    assert.equal(unreadFailed,true);assert.ok(await run("document.querySelector('.member-error').getBoundingClientRect().top<60"),'internal notification appears at the top');
  }finally{Client.prototype.messages=originalMessages;}
  await run("[...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA unread')).dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:220,clientY:290}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent==='Удалить канал').click()");
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("![...document.querySelectorAll('.member-channel')].some(e=>e.textContent.includes('QA unread'))&&!document.querySelector('.member-unread-badge')",'deleted channel clears server unread badge');
  await run("document.querySelector('.member-server-list button').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:45,clientY:120}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent==='Заглушить уведомления').click()");
  await run("[...document.querySelectorAll('.member-mute-options button')].find(e=>e.textContent==='На 15 минут').click()");
  assert.ok(await run(`Number(localStorage.getItem('pawtalk.v2.mute.${fixture.serverId}'))>Date.now()`),'per-device server mute persists');
  await run("document.querySelector('.member-server-list button').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:45,clientY:120}))");
  assert.ok(await run("[...document.querySelectorAll('[role=menuitem]')].some(e=>e.textContent==='Включить уведомления')"),'reverse mute action');
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent==='Выйти с сервера').click()");
  await run("document.querySelector('dialog .danger-button').click()");
  await until("document.querySelector('dialog [role=alert]')?.innerText.includes('другого администратора')",'last admin leave error stays in dialog');
  await run("document.querySelector('dialog .modal-heading button').click();document.querySelector('.member-error button')?.click()");
  await run("document.querySelector('.member-server-list button').dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:45,clientY:120}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent==='Изменить адрес сервера').click()");
  assert.equal(await run("getComputedStyle(document.querySelector('dialog .form-fields')).gap"),'20px');
  const addressCenters=await run("[...document.querySelectorAll('dialog .modal-actions button')].map(e=>{const r=e.getBoundingClientRect();return r.y+r.height/2})");
  assert.ok(Math.abs(addressCenters[0]-addressCenters[1])<1);
  await set('dialog input',fixture.address.split('#')[0]);
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("!document.querySelector('dialog')",'known member reconnects at pinned address without new invitation');
  assert.ok(await run("document.querySelector('.member-history').innerText.length>0"));
  assert.equal(await run("document.querySelector('.member-user-panel button[aria-label=\"Настройки\"]')"),null,'settings button exists only in rail');
  assert.equal(await run("getComputedStyle(document.querySelector('.member-rail')).borderRightWidth"),'1px');
  assert.equal(await run("getComputedStyle(document.querySelector('.member-roster')).borderLeftWidth"),'1px');
  await run(`window.desktop.membership('channel.create',{serverId:${JSON.stringify(fixture.serverId)},kind:'text',name:'QA reorder'})`);
  await until("[...document.querySelectorAll('.member-channel')].some(e=>e.textContent.includes('QA reorder'))",'second text for reorder');
  await run("(()=>{const channels=[...document.querySelectorAll('.member-channel-group')][1].querySelectorAll('.member-channel');const transfer=new DataTransfer();channels[1].dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:transfer}));channels[0].dispatchEvent(new DragEvent('drop',{bubbles:true,dataTransfer:transfer}));})()");
  await until("[...document.querySelectorAll('.member-channel-group')][1].querySelector('.member-channel').textContent.includes('QA reorder')",'channel drag changes order');
  await wait(500);
  assert.equal((await run(`window.desktop.membership('state',{serverId:${JSON.stringify(fixture.serverId)}})`)).value.channels.filter(c=>c.kind==='text')[0].name,'QA reorder','channel order is stored on server');
  const originalSidebar=await run("document.querySelector('.member-channels').getBoundingClientRect().width");
  await run("document.querySelector('.member-sidebar-divider').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowLeft',bubbles:true}))");
  await until(`document.querySelector('.member-channels').getBoundingClientRect().width<${originalSidebar}`,'sidebar keyboard resize');
  assert.ok(Number(await run("localStorage.getItem('pawtalk.v2.sidebar-width')"))<originalSidebar);
  window.show();
  await until('document.hasFocus()', 'native presence window receives focus');
  assert.ok(window.isFocused(), 'native presence window remains focused for pointer input');
  const themeColors=await run("['--sidebar-bg','--raised'].map(key=>document.documentElement.style.getPropertyValue(key))");
  for(const [sidebar,raised] of [['#11141a','#30333f'],['#f0eee7','#d7d4cb']]){
    await run(`document.documentElement.style.setProperty('--sidebar-bg',${JSON.stringify(sidebar)});document.documentElement.style.setProperty('--raised',${JSON.stringify(raised)})`);
    window.webContents.sendInputEvent({type:'mouseMove',x:700,y:100});await wait(40);
    assert.equal(await run("getComputedStyle(document.querySelector('.member-roster-person .member-status')).borderTopColor===getComputedStyle(document.querySelector('.member-roster')).backgroundColor"),true,'presence outline matches themed roster background');
    const person=await run("(()=>{const r=document.querySelector('.member-roster-person').getBoundingClientRect();return{x:Math.round(r.x+r.width/2),y:Math.round(r.y+r.height/2)}})()");
    window.webContents.sendInputEvent({type:'mouseMove',...person});
    try {
      await until("document.querySelector('.member-roster-person').matches(':hover')&&getComputedStyle(document.querySelector('.member-roster-person .member-status')).borderTopColor===getComputedStyle(document.querySelector('.member-roster-person')).backgroundColor",'themed presence outline after hover transition');
    } catch (error) {
      const pointer = await run(`(() => {
        const row = document.querySelector('.member-roster-person');
        const status = row?.querySelector('.member-status');
        const hit = document.elementFromPoint(${person.x}, ${person.y});
        return { documentFocused: document.hasFocus(), hit: hit?.tagName, hitsRow: row?.contains(hit),
          hovered: row?.matches(':hover'), border: status && getComputedStyle(status).borderTopColor,
          background: row && getComputedStyle(row).backgroundColor };
      })()`);
      console.error('Native presence hover diagnostics:', { sidebar, raised, person, windowFocused: window.isFocused(), ...pointer });
      throw error;
    }
    assert.equal(await run("document.querySelector('.member-roster-person').matches(':hover')&&getComputedStyle(document.querySelector('.member-roster-person .member-status')).borderTopColor===getComputedStyle(document.querySelector('.member-roster-person')).backgroundColor"),true,'presence outline follows hovered row background');
  }
  window.webContents.sendInputEvent({type:'mouseMove',x:700,y:100});
  await run(`['--sidebar-bg','--raised'].forEach((key,i)=>document.documentElement.style.setProperty(key,${JSON.stringify(themeColors)}[i]))`);
  const divider=await run("(()=>{const r=document.querySelector('.member-sidebar-divider').getBoundingClientRect();return{x:Math.round(r.x+r.width/2),y:120}})()");
  const beforeDrag=await run("document.querySelector('.member-channels').getBoundingClientRect().width");
  window.webContents.sendInputEvent({type:'mouseMove',...divider});window.webContents.sendInputEvent({type:'mouseDown',button:'left',clickCount:1,...divider});
  await wait(100);
  window.webContents.sendInputEvent({type:'mouseMove',modifiers:['leftButtonDown'],x:divider.x+24,y:divider.y});await wait(100);window.webContents.sendInputEvent({type:'mouseUp',button:'left',clickCount:1,x:divider.x+24,y:divider.y});
  await until(`document.querySelector('.member-channels').getBoundingClientRect().width>${beforeDrag+10}`,'sidebar native pointer resize');
  await run("document.querySelector('.member-sidebar-divider').dispatchEvent(new MouseEvent('dblclick',{bubbles:true}))");
  const width = await run("document.querySelector('.member-content').getBoundingClientRect().width");
  await run("document.querySelector('[aria-label=\"Скрыть список участников\"]').click()");
  await until(`document.querySelector('.member-content').getBoundingClientRect().width>${width + 150}`, 'hidden roster expands chat');
  await run("document.querySelector('[aria-label=\"Показать список участников\"]').click()");
  await run("document.querySelector('.member-channel-caption button').click()");
  await set('dialog input[maxlength="128"]', 'QA voice'); await run("document.querySelector('dialog form').requestSubmit()");
  await until("[...document.querySelectorAll('.member-channel')].some(e=>e.textContent.includes('QA voice'))", 'admin creates voice');
  await run("[...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA voice')).click()");
  powerMonitor.emit('suspend');await wait(1500);
  await until("![...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA voice')).disabled",'suspended join settles');
  assert.equal(await run("!!document.querySelector('.member-audio-buttons .person-network')"),false,'suspend cancels pending join');
  // Complete the simulated power cycle before exercising Paw during the call.
  powerMonitor.emit('resume');
  await run("document.querySelector('.member-audio-buttons [aria-label=\"Включить микрофон\"]')?.click()");
  // A genuine SDK connection, E2EE worker and synthetic microphone, not a UI mock.
  await run("[...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA voice')).click()");
  await until("!!document.querySelector('.member-audio-buttons .person-network')", 'LiveKit E2EE voice');
  assert.equal(await run("!!document.querySelector('.member-user-panel .member-audio-buttons .person-network')&&!!document.querySelector('.member-user-panel .member-voice-disconnect')"),true,'voice controls share the user panel');
  await run("[...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA reorder')).click()");
  assert.equal(await run("document.querySelector('.room-participants').getBoundingClientRect().height>0"),true,'switching chat keeps voice visible');
  assert.equal(await run("[...document.querySelectorAll('.member-channel.selected')].length"),2,'voice and text selections coexist');
  assert.equal(await run("document.querySelector('.member-link-button')"),null,'link action lives in profile context menu');
  const audioFlags=async()=>{const flags=await run("[...document.querySelectorAll('.member-audio-buttons button[title=\"Микрофон\"],.member-audio-buttons button[title=\"Звук\"],.member-call-controls button[title=\"Микрофон\"],.member-call-controls button[title=\"Звук\"]')].map(e=>e.getAttribute('aria-pressed')==='true')");assert.equal(flags.length,4,'bottom and call controls both exist');assert.deepEqual(flags.slice(2),flags.slice(0,2),'duplicated controls stay synchronized');return flags.slice(0,2);};
  const clickMic=()=>run("document.querySelector('.member-call-controls button[title=\"Микрофон\"]').click()");
  const clickSound=()=>run("document.querySelector('.member-audio-buttons button[title=\"Звук\"]').click()");
  await until("!!document.querySelector('.member-channel-person')",'active voice channel avatar');
  const channelIconCount=count=>until(`document.querySelector('.member-channel-person .member-channel-audio-status').querySelectorAll('svg').length===${count}`,'channel audio status icons: '+count);
  await run("document.querySelector('.room-divider').dispatchEvent(new KeyboardEvent('keydown',{key:'Home',bubbles:true}))");
  await new Promise(resolve=>setTimeout(resolve,150));
  const spacing=await run("(()=>{const pane=document.querySelector('.room-participants').getBoundingClientRect(),avatar=document.querySelector('.room-participants .person-visual').getBoundingClientRect(),buttons=document.querySelector('.member-call-controls').getBoundingClientRect();return {above:avatar.top-pane.top,below:buttons.top-avatar.bottom}})()");assert.ok(Math.abs(spacing.above-spacing.below)<2,'equal gaps above avatars and below avatars: '+JSON.stringify(spacing));
  assert.deepEqual(await audioFlags(),[false,false]);
  assert.equal(await run("(()=>{const call=document.querySelector('.member-call-controls').getBoundingClientRect(),pane=document.querySelector('.room-participants').getBoundingClientRect(),mic=document.querySelector('.member-call-controls button[title=\"Микрофон\"]').getBoundingClientRect();return Math.abs(call.left+call.width/2-pane.left-pane.width/2)<1&&mic.width===40&&mic.height===40&&!document.querySelector('.member-call-controls .person-network')})()"),true,'old call controls are centered, full-size and separate from user panel');
  await run("window.chatBeforeDock=document.querySelector('.member-chat');document.querySelector('.room-divider').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',shiftKey:true,bubbles:true}));");
  assert.equal(await run("window.chatBeforeDock===document.querySelector('.member-chat')&&document.querySelector('.room-divider').getAttribute('aria-orientation')==='vertical'"),true,'docking preserves the real chat');
  await run("document.querySelector('.room-divider').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowLeft',shiftKey:true,bubbles:true}));");
  await until("document.querySelector('.room-split-chat').hidden&&!!document.querySelector('.room-chat-restore')",'real chat can be collapsed');
  await run("document.querySelector('.room-chat-restore').click()");
  assert.equal(await run("window.chatBeforeDock===document.querySelector('.member-chat')&&!document.querySelector('.room-split-chat').hidden"),true,'restoring preserves the live chat');
  await run("document.querySelector('.room-divider').dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',shiftKey:true,bubbles:true}));");
  if (fullScreenCapture || friendsNavigationCapture) {
    const { BrowserWindow } = require('electron');
    const target = new BrowserWindow({ width: 680, height: 570, show: false, frame: false });
    const replacement = new BrowserWindow({ width: 480, height: 300, show: false, frame: false });
    try {
      await target.loadURL('data:text/html,' + encodeURIComponent('<title>PawTalk screen capture fixture</title><body style="background:#16a34a"></body>'));
      target.showInactive();
      await until("!!document.querySelector('.member-call-controls .dev-stream-share:not(:disabled)')",'screen publish allowed by the live lease');
      if (fullScreenCapture) {
        assert.equal(await run('(async()=>{try {const stream=await navigator.mediaDevices.getDisplayMedia({video:true});stream.getTracks().forEach(t=>t.stop());return false;} catch{return true;}})()'),true,'capture requires a selected source');
      }
      await run("document.querySelector('.member-call-controls .dev-stream-share').click()");
      if (fullScreenCapture && require('electron').screen.getAllDisplays().length === 1) {
        await run("document.querySelectorAll('.dev-stream-picker-types button')[1].click()");
        await until(`!!document.querySelector('.dev-stream-sources button[aria-pressed=true]:not(:disabled)') &&
          !document.querySelector('.dev-stream-picker .modal-actions .primary').disabled`, 'the only monitor is selected automatically');
        await run("document.querySelectorAll('.dev-stream-picker-types button')[0].click()");
      }
      const source = ".dev-stream-picker .dev-stream-sources button[title='PawTalk screen capture fixture']";
      await until('document.querySelector('+JSON.stringify(source)+')?.disabled === false','green fixture is selectable');
      await run('document.querySelector('+JSON.stringify(source)+').click()');
      if (fullScreenCapture) {
        const heights = await run("[...document.querySelector('.dev-stream-picker .form-grid select').options].filter(option=>option.value!=='original').map(option=>Number(option.value))");
        const physicalHeight = require('electron').screen.dipToScreenRect(target, target.getBounds()).height;
        assert.ok(heights.every(height => height <= physicalHeight + 2), `picker offers ${heights} for a ${physicalHeight}px window`);
      }
      await run(`const resolution = document.querySelector('.dev-stream-picker .form-grid select');
        resolution.value = 'original'; resolution.dispatchEvent(new Event('change', { bubbles: true }));`);
      await run("document.querySelector('.dev-stream-picker .modal-actions .primary').click()");
      await until("document.querySelector('.dev-stream-picture video')?.videoWidth>0",'local screen video has frames');
      await until("document.querySelector('.dev-stream-share[aria-pressed=true]')&&!document.querySelector('.dev-stream-picker')",'capture is published to LiveKit');
      const streamId = await run("document.querySelector('.dev-stream-picture')?.getAttribute('data-stream')");
      assert.ok(streamId, 'active publication has a stream ID');
      await openPersonalProfile();
      await until("!!document.querySelector('.member-audio-buttons .person-network') && !!document.querySelector('.member-audio-buttons .dev-stream-share[aria-pressed=true]')", 'personal profile preserves voice and active sharing controls');
      await run("document.querySelector('.member-server-list button').click()");
      await until(`document.querySelector('.dev-stream-picture')?.getAttribute('data-stream')===${JSON.stringify(streamId)} && document.querySelector('.dev-stream-picture video')?.videoWidth>0`, 'the same screen publication has frames on return to Community');
      await until("(()=>{const v=document.querySelector('.dev-stream-picture video');if(!v?.videoWidth)return false;const c=document.createElement('canvas');c.width=c.height=1;const context=c.getContext('2d');context.drawImage(v,0,0,1,1);const p=context.getImageData(0,0,1,1).data;return p[1]>p[0]*1.7&&p[1]>p[2]*1.5;})()",'the selected green window is the source of the displayed frames');
      if (friendsNavigationCapture) {
        await run("document.querySelector('.member-call-controls .dev-stream-share[aria-pressed=true]').click()");
        await until("!document.querySelector('.dev-stream-picture video') && !document.querySelector('.dev-stream-share[aria-pressed=true]')", 'synthetic screen capture stops');
        console.log('PASS Friends profile navigation preserves an active LiveKit synthetic-window publication');
        return;
      }
      const badge = '.member-channels .channel-stream-badge';
      await until(`document.querySelector('${badge}')?.textContent.trim() === 'Стримит'`, 'the active voice row shows the stream badge');
      const badgeGeometry = () => run(`(() => {
        const badge = document.querySelector('${badge}');
        const row = badge.closest('.member-channel-person');
        const box = badge.getBoundingClientRect(), rowBox = row.getBoundingClientRect();
        const right = rowBox.right - parseFloat(getComputedStyle(row).paddingRight);
        return { height: box.height, width: box.width, rightOffset: right - box.right };
      })()`);
      const compact = await badgeGeometry();
      assert.ok(compact.height <= 15 && compact.width <= 52 && Math.abs(compact.rightOffset) < 1,
        `the compact badge fits its label and aligns to the right edge of the row: ${JSON.stringify(compact)}`);
      await clickMic();
      await until(`!!document.querySelector('.channel-stream-member .person-status-icons svg')`, 'microphone status appears beside the badge');
      assert.deepEqual(await badgeGeometry(), compact, 'the microphone status keeps the badge at the same right edge');
      await clickMic();
      assert.equal(await run("!!document.querySelector('.channel-stream-preview video')"), false, 'preview is attached on demand');
      await run(`document.querySelector('${badge}').dispatchEvent(new PointerEvent('pointerover', { bubbles: true, pointerType: 'mouse' }))`);
      await until(`(() => {
        const preview = document.querySelector('.channel-stream-preview video');
        const main = document.querySelector('.dev-stream-picture video');
        return preview?.videoWidth > 0 && preview.muted &&
          preview.srcObject.getVideoTracks()[0].id === main.srcObject.getVideoTracks()[0].id;
      })()`, 'hovering the badge plays the same stream silently');
      const anchor = await run(`(() => {
        const badge = document.querySelector('${badge}').getBoundingClientRect();
        const preview = document.querySelector('.channel-stream-preview').getBoundingClientRect();
        return preview.left >= badge.right && preview.right <= innerWidth && preview.top >= 0 && preview.bottom <= innerHeight;
      })()`);
      assert.equal(anchor, true, 'the tooltip stays on screen and outside the sidebar row');
      await run("window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))");
      await until("!document.querySelector('.channel-stream-preview') && document.querySelector('.dev-stream-picture video')?.videoWidth > 0",
        'dismissal removes only the hover preview');
      await run(`document.querySelector('${badge}').dispatchEvent(new FocusEvent('focusin', { bubbles: true }))`);
      await until("!!document.querySelector('.channel-stream-preview')", 'keyboard focus opens the preview');
      await run(`document.querySelector('${badge}').dispatchEvent(new FocusEvent('focusout', { bubbles: true }))`);
      await until("!document.querySelector('.channel-stream-preview')", 'losing focus dismisses the preview');
      const originalConstraints = await run("document.querySelector('.dev-stream-picture video').srcObject.getVideoTracks()[0].getConstraints()");
      assert.equal(originalConstraints.resizeMode, 'none');
      assert.equal(originalConstraints.height, undefined, 'original does not cap the captured window dimensions');
      assert.equal(await run("document.querySelector('.dev-stream-picture video').srcObject.getVideoTracks()[0].contentHint"),
        'detail', '30 FPS starts with the detail preference automatically');
      const initialHeight = await run("document.querySelector('.dev-stream-picture video').videoHeight");
      target.setSize(740, 660);
      await until(`document.querySelector('.dev-stream-picture video')?.videoHeight > ${initialHeight} + 20`,
        'the original capture follows a taller window without retaining its initial height cap');
      assert.deepEqual(await audioFlags(),[false,false],'screen capture keeps both voice controls intact');
      target.minimize();
      await until("document.querySelector('[data-stream-status=minimized]')?.textContent === 'Автор свернул приложение'",'minimized window shows the illustrated status');
      target.restore();
      await until("!document.querySelector('[data-stream-status]') && !!document.querySelector('.dev-stream-share[aria-pressed=true]')",'restoring the window resumes the same capture');
      const replacementTitle = 'PawTalk red replacement fixture ' + 'long application title '.repeat(12).trim();
      await replacement.loadURL('data:text/html,' + encodeURIComponent(`<title>${replacementTitle}</title><body style="background:#dc2626"></body>`));
      replacement.showInactive();
      replacement.minimize();
      const openReplacement = async () => {
        await run("document.querySelector('.member-call-controls button[title=\"Настройки стрима\"]').click()");
        await until("!!document.querySelector('.dev-stream-options:popover-open')", 'the stream arrow opens its menu');
        await run("document.querySelector('.dev-stream-options button').click()");
      };
      const replacementSelector = JSON.stringify(`.dev-stream-picker .dev-stream-sources button[title="${replacementTitle}"]`);
      await openReplacement();
      await until(`document.querySelector(${replacementSelector})?.disabled === false`, 'the minimized replacement is selectable');
      assert.equal(await run(`(() => {
        const name = document.querySelector(${replacementSelector}).querySelector('.screen-source-name');
        return getComputedStyle(name).whiteSpace === 'nowrap' && getComputedStyle(name).textOverflow === 'ellipsis' &&
          name.scrollWidth > name.clientWidth;
      })()`), true, 'the full title stays on the card tooltip and the visible title is ellipsized');
      await run("document.querySelector('.dev-stream-picker .modal-actions button').click()");
      assert.equal(await run("!!document.querySelector('.dev-stream-share[aria-pressed=true]')"), true, 'cancel keeps the current stream');
      assert.equal(replacement.isMinimized(), true, 'listing and cancelling do not restore the window');
      await openReplacement();
      await until(`document.querySelector(${replacementSelector})?.disabled === false`, 'the replacement is still selectable');
      await run(`document.querySelector(${replacementSelector}).click();
        const fps = document.querySelectorAll('.dev-stream-picker .form-grid select')[1];
        fps.value = '60'; fps.dispatchEvent(new Event('change', { bubbles: true }));`);
      assert.equal(await run("document.querySelectorAll('.dev-stream-picker select').length"), 2,
        'resolution and frame rate are the only video selectors');
      await run("document.querySelector('.dev-stream-picker .modal-actions .primary').click()");
      await until("(()=>{const v=document.querySelector('.dev-stream-picture video');if(!v?.videoWidth)return false;const c=document.createElement('canvas');c.width=c.height=1;const context=c.getContext('2d');context.drawImage(v,0,0,1,1);const p=context.getImageData(0,0,1,1).data;return p[0]>p[1]*2&&p[0]>p[2]*2;})()",
        'the restored red window replaces the green source');
      await until("!document.querySelector('.dev-stream-picker') && !!document.querySelector('.dev-stream-share[aria-pressed=true]')", 'replacement is published');
      assert.equal(replacement.isMinimized(), false, 'explicit confirmation restores the selected window');
      assert.equal(await run("document.querySelector('.dev-stream-picture video').srcObject.getVideoTracks()[0].contentHint"), 'detail');
      await run("document.querySelector('.dev-stream-share[aria-pressed=true]').click()");
      await until("!document.querySelector('.dev-stream-picture video')&&!document.querySelector('.dev-stream-share[aria-pressed=true]')",'screen share stops and the ordinary voice view returns');
      assert.equal(await run(`!!document.querySelector('${badge}')`), false, 'stopping the stream removes the sidebar badge');
      const diagnosticFile = path.join(app.getPath('userData'), 'diagnostics', 'screen-share.jsonl');
      const diagnostic = (await fs.readFile(diagnosticFile, 'utf8')).trim().split('\n').map(JSON.parse);
      assert.deepEqual(diagnostic.filter(entry => ['request', 'captured', 'video-published', 'manual-stop'].includes(entry.event))
        .map(entry => entry.event), ['request', 'captured', 'video-published', 'request', 'captured', 'video-published', 'manual-stop']);
      assert.equal(diagnostic.find(entry => entry.event === 'request').source, 'window');
      assert.ok(diagnostic.some(entry => entry.event === 'captured' && entry.source === 'window' && entry.height > 480),
        'nearby lower preset does not reduce the captured window to 480p');
      assert.ok(diagnostic.some(entry => entry.event === 'captured' && entry.fps === 60 && entry.priority === 'detail'),
        '60 FPS starts with the detail preference automatically');
      assert.equal(diagnostic.find(entry => entry.event === 'manual-stop').videoLive, true);
      assert.ok(!JSON.stringify(diagnostic).includes('PawTalk screen capture fixture'), 'capture titles stay out of diagnostics');
      console.log('PASS Electron selected window transmits real screen frames over the LiveKit publisher');
      const player = require('node:child_process').spawn(process.execPath,
        [path.join(__dirname, 'application-audio-native.cjs'), '--tone', '460'], { stdio: 'ignore' });
      try {
        await until(`window.desktop.screenCaptureSources('window').then(sources => sources.some(item =>
          item.name === 'PawTalk synthetic application audio 460' && item.applicationAudio))`, 'Windows process-audio source is ready');
        await run("document.querySelector('.member-call-controls .dev-stream-share').click()");
        const application = ".dev-stream-picker .dev-stream-sources button[title='PawTalk synthetic application audio 460']";
        await until('document.querySelector('+JSON.stringify(application)+')?.disabled === false', 'application source is selectable');
        await run('document.querySelector('+JSON.stringify(application)+').click()');
        const checkbox = ".dev-stream-picker .screen-share-audio-option input";
        assert.equal(await run(`document.querySelector('${checkbox}').checked`), false, 'application audio is opt-in');
        await run(`document.querySelector('${checkbox}').click()`);
        await run("document.querySelector('.dev-stream-picker .modal-actions .primary').click()");
        await until("document.querySelector('.dev-stream-share[aria-pressed=true]') && !document.querySelector('.dev-stream-picker')", 'application capture starts over LiveKit');
        const appCapture = (await fs.readFile(diagnosticFile, 'utf8')).trim().split('\n').map(JSON.parse).slice(diagnostic.length);
        assert.ok(appCapture.some(entry => entry.event === 'audio-published' && entry.audioLive), 'selected application audio is published');
        assert.equal(await run("!!document.querySelector('.dev-stream-volume-button')"), false, 'application audio remains silent in the author preview');
        await run("document.querySelector('.dev-stream-share[aria-pressed=true]').click()");
        await until("!document.querySelector('.dev-stream-share[aria-pressed=true]')", 'application capture stops');
        console.log('PASS actual client publishes native application audio over LiveKit and keeps the presenter preview silent');
      } finally { player.kill(); }
    } finally {
      target.destroy();
      replacement.destroy();
    }
  }
  await channelIconCount(0);
  await clickSound();assert.deepEqual(await audioFlags(),[true,true],'deafen mutes both');
  await channelIconCount(2);
  await window.webContents.capturePage(undefined,{stayHidden:true,stayAwake:true});await wait(150);
  await fs.mkdir(path.resolve('release/qa'),{recursive:true});
  await fs.writeFile(path.resolve('release/qa/channel-avatar-audio-status.png'),(await window.webContents.capturePage(undefined,{stayHidden:true,stayAwake:true})).toPNG());
  await clickMic();assert.deepEqual(await audioFlags(),[false,false],'microphone restores both after deafen');
  await channelIconCount(0);
  await clickMic();assert.deepEqual(await audioFlags(),[true,false],'microphone-only mute preserves playback');
  await channelIconCount(1);
  await clickSound();assert.deepEqual(await audioFlags(),[true,true]);
  await clickSound();assert.deepEqual(await audioFlags(),[false,false],'sound restores both even after microphone-only mute');
  window.webContents.send('action','deafen');await until("document.querySelector('.member-audio-buttons button[title=\"Звук\"]').getAttribute('aria-pressed')==='true'",'deafen shortcut');
  assert.deepEqual(await audioFlags(),[true,true]);
  window.webContents.send('action','mute');await until("document.querySelector('.member-audio-buttons button[title=\"Звук\"]').getAttribute('aria-pressed')==='false'",'mic shortcut restores audio');
  assert.deepEqual(await audioFlags(),[false,false]);
  const currentState=(await run(`window.desktop.membership('state',{serverId:${JSON.stringify(fixture.serverId)}})`)).value;
  const voiceChannel=currentState.channels.find(channel=>channel.name==='QA voice');
  await guest.voice(fixture.serverId,voiceChannel.id);
  await until("[...document.querySelectorAll('.member-channel-people')].some(e=>e.querySelectorAll('.avatar').length===2)",'voice slot avatars');
  const avatarBoxes=await run("(()=>{const row=[...document.querySelectorAll('.member-channel-people')].find(e=>e.querySelectorAll('.avatar').length===2);return [...row.querySelectorAll('.avatar')].map(e=>{const r=e.getBoundingClientRect();return{x:r.x,y:r.y}})})()");
  assert.ok(Math.abs(avatarBoxes[0].y-avatarBoxes[1].y)<1&&avatarBoxes[0].x!==avatarBoxes[1].x,'voice avatars stay horizontal');
  const other=await run(`window.desktop.membership('channel.create',{serverId:${JSON.stringify(fixture.serverId)},kind:'voice',name:'QA other voice'})`);
  await guest.request(fixture.serverId,'/api/v2/voice/leave','POST',{});await guest.voice(fixture.serverId,other.value.id);
  await until("[...document.querySelectorAll('.member-channel-people')].filter(e=>e.querySelector('.avatar')).length===2",'two occupied voice channels');
  const orb=await run("(()=>{const r=document.querySelector('.member-server-list button').getBoundingClientRect();return{x:Math.round(r.x+r.width/2),y:Math.round(r.y+r.height/2)}})()");
  window.webContents.sendInputEvent({type:'mouseMove',...orb});
  await until("document.querySelector('.server-voice-preview')?.innerText.includes('QA other voice')&&document.querySelector('.server-voice-preview')?.innerText.includes('QA voice')",'server hover previews every occupied channel');
  window.webContents.sendInputEvent({type:'mouseMove',x:700,y:500});
  await guest.request(fixture.serverId,'/api/v2/voice/leave','POST',{});
  await run("document.querySelector('.member-rail-settings').click()");
  await run("document.querySelector('#settings-tab-voice').click()");
  await until("!!document.querySelector('.mic-test-button')&&!document.querySelector('.mic-test-button').disabled",'voice settings reuse the connected microphone');
  await run("document.querySelector('dialog .modal-heading button').click()");
  assert.equal(await run("!!document.querySelector('.member-audio-buttons .person-network')"),true,'closing settings preserves active microphone and voice');
  const nonDefaultChat = currentState.channels.filter(channel => channel.kind === 'text')[1];
  assert.ok(nonDefaultChat, 'fixture has a non-default text channel');
  await run("[...document.querySelectorAll('.member-channel')].find(b=>b.querySelector('span')?.textContent===" + JSON.stringify(nonDefaultChat.name) + ").click()");
  const sameChat = "document.querySelector('.member-chat')?.getAttribute('aria-label')===" + JSON.stringify(nonDefaultChat.name);
  await until(sameChat, 'selected the non-default Community channel');
  await openPersonalProfile();
  assert.equal(await run("!!document.querySelector('.member-audio-buttons .person-network') && !!document.querySelector('.member-user-panel .member-voice-disconnect')"), true, 'personal profile navigation preserves shared voice controls');
  await run("document.querySelector('.member-server-list button').click()");
  await until("!!document.querySelector('.member-composer') && !!document.querySelector('.member-server-list [aria-current=page]') && !!document.querySelector('.member-audio-buttons .person-network')", 'Community chat is selected while voice stays connected');
  assert.equal(await run("!!document.querySelector('.member-home[aria-current], .friends-nav-profile')"), false, 'personal workspace navigation is hidden inside Community');
  assert.equal(await run(sameChat), true, 'first return restores the non-default channel');
  await run("document.querySelector('.member-home').click()");
  await until("!!document.querySelector('.friends-nav-profile[aria-current=page]')", 'Paw remembers the last personal page');
  await run("document.querySelector('.member-server-list button').click()");
  await until("!!document.querySelector('.member-composer')", 'return to the Community channel after revisiting Paw');
  assert.equal(await run(sameChat), true, 'second return restores the non-default channel');
  await run("[...document.querySelectorAll('.member-channel')].find(e=>e.textContent.includes('QA voice')).dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,clientX:220,clientY:150}))");
  await run("[...document.querySelectorAll('[role=menuitem]')].find(e=>e.textContent.includes('Удалить канал')).click()");
  assert.equal(await run("(()=>{const b=[...document.querySelectorAll('dialog .modal-actions button')].map(e=>e.getBoundingClientRect());return b.length===2&&Math.abs(b[0].top+b[0].height/2-b[1].top-b[1].height/2)<1})()"),true,'confirmation button centers');
  await run("document.querySelector('dialog form').requestSubmit()");
  await until("!document.querySelector('.member-audio-buttons .person-network')", 'occupied channel deletion ends voice');
  await until("!document.querySelector('dialog')&&!document.querySelector('.member-channel-people .avatar')", 'deleted channel clears roster');
  assert.ok(await run("!!document.querySelector('.member-composer')&&!!document.querySelector('.member-roster-person')"),'deletion preserves server membership and chat');
  await run("document.querySelector('.member-error button')?.click()");
  window.showInactive(); await wait(300);
  await fs.mkdir(path.resolve('release/qa'), { recursive: true });
  await fs.writeFile(path.resolve('release/qa/membership-roster.png'), (await window.webContents.capturePage()).toPNG());
  await run("document.querySelector('[aria-label=\"Скрыть список участников\"]').click()");
  await wait(200);
  await fs.writeFile(path.resolve('release/qa/membership-no-roster.png'), (await window.webContents.capturePage()).toPNG());
  await run("document.querySelector('.member-rail-settings').click()");
  await until("!!document.querySelector('#settings-tab-language')",'settings');
  await run("document.querySelector('#settings-tab-appearance').click()");
  await set('dialog input[type="range"][max="24"]','24');
  await run("document.querySelector('#settings-tab-language').click()");
  await run("(()=>{const e=document.querySelector('.settings-content select');Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(e,'en');e.dispatchEvent(new Event('change',{bubbles:true}));})()");
  await until("document.documentElement.lang==='en'",'English UI');
  await run("document.querySelector('dialog .modal-heading button').click()");
  await until("!!document.querySelector('[aria-label=\"Show member list\"]')",'translated member controls');
  window.webContents.debugger.attach('1.3');
  await window.webContents.debugger.sendCommand('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  assert.equal(await run("matchMedia('(prefers-reduced-motion:reduce)').matches"),true);
  assert.ok(await run("parseFloat(getComputedStyle(document.querySelector('.member-roster-toggle')).borderTopLeftRadius)>10"),'participant toggle honors maximum radius');
  await wait(150);await fs.writeFile(path.resolve('release/qa/membership-english.png'),(await window.webContents.capturePage()).toPNG());
  console.log('PASS actual main/preload/renderer + TLS bootstrap + DPAPI + encrypted chat + channels + roster + E2EE LiveKit synthetic microphone');
  } finally {dialog.showSaveDialog=saveDialog;await clipboard.write(originalClipboard);}
}
