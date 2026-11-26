// Real native API + restricted Electron IPC. Only the advertised public media
// hostname is varied to reproduce published standalone Server LAN behavior.
const { app, net } = require('electron');
const assert = require('node:assert/strict');
const path = require('node:path');
const os = require('node:os');
app.setPath('userData',path.join(os.tmpdir(),'pawtalk-native-connect-'+process.pid));
app.disableHardwareAcceleration();
process.argv.push('--smoke','--offscreen-smoke');
const bare = process.env.PAWTALK_TEST_INVITATION;
const password = process.env.PAWTALK_TEST_PASSWORD;
const key = process.env.PAWTALK_TEST_MEDIA_KEY;
assert.ok(bare && password && key,'requires isolated native smoke fixture');
const ui = new URL(process.env.PAWTALK_UI_TEST_URL);
assert.equal(ui.protocol,'http:');assert.equal(ui.hostname,'127.0.0.1');
assert.equal(ui.pathname,'/');assert.ok(!ui.username&&!ui.password&&!ui.search&&!ui.hash);
const fetch = net.fetch.bind(net);
net.fetch = async (value,options) => {
 const response = await fetch(value,options);
 if(new URL(String(value)).pathname==='/api/connect' && response.ok) {
  const body = await response.json();
  const voice = new URL(body.url); voice.hostname='203.0.113.10'; body.url=voice.toString();
  return new Response(JSON.stringify(body),{status:response.status,headers:{'Content-Type':'application/json'}});
 }
 return response;
};
app.on('browser-window-created',(_event,win)=>{
 // Keep production main/preload/IPC intact, but load this harness's real Vite
 // renderer. Server-only verification intentionally has no Client dist/native
 // build, and must not accidentally succeed by finding a stale dist directory.
 const loadFile=win.loadFile.bind(win);
 win.loadFile=(file,...args)=>path.resolve(file)===path.resolve(__dirname,'../../../../dist/index.html')?win.loadURL(ui.href):loadFile(file,...args);
 win.webContents.on('did-fail-load',(_event,code,description)=>console.error('Native renderer load failed:',code,description));
 win.webContents.once('did-finish-load',async()=>{
  const run=code=>win.webContents.executeJavaScript(code,true);
  const until=async code=>{for(let i=0;i<400;i++){if(await run(code))return;await new Promise(r=>setTimeout(r,50));}throw Error('native connect UI timed out');};
  try {
   assert.equal(new URL(win.webContents.getURL()).origin,ui.origin,'actual harness renderer, independent of Client dist');
   await until(`!!document.querySelector('.friends-workspace')`);
   await run(`document.querySelector('.onboarding-actions .quiet')?.click()`);
   const link=bare+'#password='+encodeURIComponent(password);
   await run("document.querySelector('.member-server-actions').click()");
   await until("!!document.querySelector('.member-server-actions-modal[open]')");
   await run("[...document.querySelectorAll('.member-server-actions-modal button')].find(b=>b.textContent==='Присоединиться к серверу').click()");
   await run(`(()=>{const el=document.querySelector('dialog input');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,${JSON.stringify(link)});el.dispatchEvent(new Event('input',{bubbles:true}));})()`);
   await run(`document.querySelector('.join-submit').click()`);
   await until(`document.querySelectorAll('dialog:last-of-type input[type=password]').length===2`);
   assert.equal(await run(`document.querySelector('dialog:last-of-type input[type=password]').value`),password);
   const base = process.env.PAWTALK_TEST_SERVER;
   let verified;
   for(const address of [link,base]) {
    const result = await run(`window.desktop.connect(${JSON.stringify({address,nickname:'Native IPC',password,e2eeKey:key})})`);
    assert.equal(result.error,undefined,result.error);
    assert.equal(result.url,base.replace('https:','wss:')+'/rtc');
    assert.equal(result.e2eeRequired,true);
    assert.equal(result.e2eeKey,key);
    assert.match(result.roomId,/^[a-f0-9]{64}$/);
    if(verified){assert.equal(result.roomId,verified.roomId);assert.equal(result.bookmarkAddress,verified.bookmarkAddress);}
    verified=result;
   }
   const wrong=await run(`window.desktop.connect(${JSON.stringify({address:link,nickname:'Native IPC',password,e2eeKey:'b'.repeat(64)})})`);
   assert.match(wrong.error,/E2EE/);
   assert.equal(wrong.credentialsRequired,true,'wrong E2EE key is an actual credentials rejection');
   const wrongPassword=await run(`window.desktop.connect(${JSON.stringify({address:link,nickname:'Native IPC',password:'explicit-wrong-password',e2eeKey:key})})`);
   assert.match(wrongPassword.error,/пароль/i,'edited password must override the old password embedded in the URL');
   assert.equal(wrongPassword.credentialsRequired,true);
   await run(`window.desktop.savePassword(${JSON.stringify({address:verified.bookmarkAddress,password:'stale-bookmark-password',e2eeKey:key})})`);
   const locked=await run(`window.desktop.roomPreview(${JSON.stringify(verified.bookmarkAddress)},${JSON.stringify({after:0,roomId:verified.roomId})})`);
   assert.deepEqual(locked,{status:'locked'},'a wrong bookmark may not borrow the active session token');
   assert.equal(await run(`window.desktop.roomPresence(${JSON.stringify(verified.bookmarkAddress)})`),null);
   console.log('PASS real native API and Electron IPC: password-bearing invitation prompts for E2EE; manual IP/key login; public media host uses authenticated LAN proxy; wrong key rejected');
   app.exit(0);
  }catch(error){console.error(error?.stack||String(error));app.exit(1);}
 });
});
require('../electron/main.cjs');
