const {app}=require('electron');
const fs=require('node:fs/promises'),path=require('node:path'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createClient}=require('../../../client/windows/tests/membership-electron-client.cjs');
const {runMigrationPhase}=require('../../tests/protected_migration_client.cjs');
const {createProtectedRelayOperatorActions}=require('../../../client/windows/electron/protected-relay-operator-ipc.cjs');
const {decodeRelayInvitation}=require('../../../client/windows/electron/relay-admission-invitation-wire.cjs');
const {permanentOwnDevicePairDigest}=require('../../../client/windows/electron/friends-permanent-own-device-pair.cjs');
const fixtureText='Manager API 2 encrypted restore fixture';
app.setPath('userData',path.join(process.env.PAWTALK_APP_TEST_DIR,'profile'));app.disableHardwareAcceleration();
app.whenReady().then(async()=>{
 const input=JSON.parse(await fs.readFile(process.env.PAWTALK_APP_TEST_INPUT,'utf8')),profile=app.getPath('userData'),client=createClient(path.join(profile,'credentials'));
 if(input.mode==='protected-migration'){
  const result=await runMigrationPhase(client,{...input,expectedText:fixtureText});
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify(result),{mode:0o600});
  app.exit(0);return;
 }
 if(input.mode==='relay-observation'){
  assert.match(input.cutoverDigest,/^[a-f0-9]{64}$/);
  const record=(await client.registry())[0];assert.ok(record);
  const connection=await client.openStoredProtectedRuntime(record.serverId);
  assert.equal(connection.cutoverDigest,input.cutoverDigest);
  let observation;
  try{
   const health=await client.readProtectedRelayObservation(connection,'health',()=>true);
   observation={status:'ready',desiredMode:health.desiredMode,appliedMode:health.appliedMode,
    health:health.health,pressure:health.pressure,diskPressure:health.diskPressure,
    brokerObservation:health.brokerObservation};
  }catch(error){
   const known=['RELAY_UNAVAILABLE','RELAY_OPERATOR_DENIED','RELAY_OPERATOR_HEAD_CHANGED','INVALID_API_RESPONSE'];
   observation={status:'unavailable',code:known.includes(error.code)?error.code:'other'};
  }
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify(observation),{mode:0o600});
  app.exit(0);return;
 }
 if(input.mode==='community-invite'){
  assert.equal(process.env.GITHUB_ACTIONS,'true');
  assert.equal(process.env.CI,'true');
  assert.equal(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E,'1');
  assert.match(input.cutoverDigest,/^[a-f0-9]{64}$/);
  const record=(await client.registry())[0];assert.ok(record);
  const connection=await client.openStoredProtectedRuntime(record.serverId);
  assert.equal(connection.cutoverDigest,input.cutoverDigest);
  const state=await client.readProtectedRuntimeState(connection);
  assert.equal(state.apiProtocolVersion,3);
  assert.equal(state.canManageChannels,true);
  const issued=await client.createProtectedInvite(connection,{maxUses:1});
  assert.equal(typeof issued?.link,'string');
  assert.ok(issued.link.length>0&&issued.link.length<4096);
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,
   JSON.stringify({serverId:record.serverId,invitation:issued.link}),{mode:0o600});
  app.exit(0);return;
 }
 if(input.mode==='protected-identity'){
  assert.equal(process.env.GITHUB_ACTIONS,'true');
  assert.equal(process.env.CI,'true');
  assert.equal(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E,'1');
  assert.match(input.cutoverDigest,/^[a-f0-9]{64}$/);
  const record=(await client.registry())[0];assert.ok(record);
  const connection=await client.openStoredProtectedRuntime(record.serverId);
  assert.equal(connection.cutoverDigest,input.cutoverDigest);
  const state=await client.readProtectedRuntimeState(connection);
  assert.equal(state.apiProtocolVersion,3);
  assert.equal(state.canManageChannels,true);
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,
   JSON.stringify({serverId:record.serverId}),{mode:0o600});
  console.log('PASS native OS-protected API 3 Client: protected-identity');app.exit(0);return;
 }
 if(input.mode==='relay-invite'||input.mode==='relay-health'){
  assert.match(input.cutoverDigest,/^[a-f0-9]{64}$/);
  if(input.mode==='relay-invite')assert.match(input.targetProfileId,/^[a-f0-9]{64}$/);
  const record=(await client.registry())[0];assert.ok(record,'native client lost its protected membership');
  const connection=await client.openStoredProtectedRuntime(record.serverId);
  assert.equal(connection.cutoverDigest,input.cutoverDigest);
  const state=await client.readProtectedRuntimeState(connection);
  assert.equal(state.apiProtocolVersion,3);
  assert.equal(state.canManageChannels,true);
  const channel=state.channels.find(entry=>entry.kind==='text');assert.ok(channel);
  const history=await client.readProtectedChatPage(connection,channel.id,0);
  assert.ok(history.messages.some(message=>message.text===fixtureText),'protected history lost after host lifecycle');
  let invitation;
  const actions=createProtectedRelayOperatorActions({client,getConnection:()=>connection,
   authorize(){},copyInvite(value){invitation=value;}});
  const call=(action,fields={})=>actions['relay.operator.'+action]({serverId:record.serverId,...fields},{});
  // A freshly reopened Relay starts its pressure monitor constrained until
  // several low-pressure samples have completed. Readiness for new intake is
  // narrower than an OPEN command or a successful capabilities response.
  let intakeReady=false,lastPressure='unavailable';
  // A health read uses two operator requests. Keep this disposable probe well
  // below the shared 60/minute address budget, and honor a real 429 cooldown.
  const deadline=Date.now()+120_000;
  while(Date.now()<deadline){
   let waitMs=4_000;
   try{
    const health=await call('health');
    lastPressure=health.pressure;
    if(health.desiredMode==='running'&&health.pressure==='normal'){intakeReady=true;break;}
   }catch(error){
    const limited=error.code==='RATE_LIMIT'&&error.status===429&&
     Number.isInteger(error.retryAfter)&&error.retryAfter>=1&&error.retryAfter<=60;
    if(!limited&&error.code!=='RELAY_UNAVAILABLE'&&error.code!=='RELAY_OPERATOR_DENIED'&&
       !(error.code==='INVALID_API_RESPONSE'&&error.status===503))throw error;
    lastPressure=error.code;
    if(limited)waitMs=Math.max(waitMs,error.retryAfter*1000);
   }
   await new Promise(resolve=>setTimeout(resolve,Math.min(waitMs,Math.max(0,deadline-Date.now()))));
  }
  if(!intakeReady&&process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E==='1'){
   let diagnostic;
   try{
    const access=await client.readProtectedRelayOperator(connection,()=>true);
    diagnostic={access:access?'present':'denied',healthAdvertised:access?.observations.includes('health')??false,
     scopes:access?.scopes??null,headRevision:access?.head.revision??null};
   }catch(error){diagnostic={access:'error',code:error.code??null,status:error.status??null};}
   try{
    const state=await client.readProtectedRuntimeState(connection);
    diagnostic.originalCommunity={available:true,protocol:state.apiProtocolVersion,canManageChannels:state.canManageChannels};
   }catch(error){diagnostic.originalCommunity={available:false,code:error.code??null,status:error.status??null};}
   let fresh;
   try{fresh=await client.openStoredProtectedRuntime(record.serverId);}
   catch(error){diagnostic.freshSession={opened:false,code:error.code??null,status:error.status??null};}
   if(fresh){
    try{
     const access=await client.readProtectedRelayOperator(fresh,()=>true);
     diagnostic.freshSession={opened:true,sameBinding:fresh.binding===connection.binding,
      access:access?'present':'denied',healthAdvertised:access?.observations.includes('health')??false};
    }catch(error){diagnostic.freshSession={opened:true,sameBinding:fresh.binding===connection.binding,
     access:'error',code:error.code??null,status:error.status??null};}
   }
   console.error('MANAGED_RELAY_OPERATOR_ACCESS',JSON.stringify(diagnostic));
  }
  assert.ok(intakeReady,`Managed Relay invitation intake did not become ready: ${lastPressure}`);
  if(input.mode==='relay-health'){
   await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify({status:'ready',pressure:lastPressure}),{mode:0o600});
   console.log('PASS native OS-protected API 3 Client: relay-health');app.exit(0);return;
  }
  const list=await call('invites.list');
  const preview=await call('invites.preview',{pageId:list.pageId,kind:'create',profileId:input.targetProfileId,
   expiresAtMs:Date.now()+5*60_000,grantExpiresAtMs:Date.now()+30*60_000});
  try{
   assert.equal((await call('invites.commit',{previewId:preview.previewId})).kind,'create');
  }catch(error){
   if(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E==='1')console.error('MANAGED_RELAY_INVITE_PRESSURE',lastPressure);
   throw error;
  }
  const carrier=decodeRelayInvitation(invitation);
  assert.equal(carrier?.profileId,input.targetProfileId);
  const result={serverId:record.serverId,profile,address:record.address,deviceId:(await client.identity()).deviceId,
   relayInvitation:{origin:carrier.origin,relayId:carrier.relayId,generationId:carrier.generationId,
    tlsFingerprint:carrier.tlsFingerprint}};
  if(input.includeInvitationForInstalledQA){
   assert.equal(process.env.GITHUB_ACTIONS,'true');
   assert.equal(process.env.CI,'true');
   assert.equal(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E,'1');
   result.invitation=invitation;
  }
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify(result),{mode:0o600});
  console.log('PASS native OS-protected API 3 Client: relay-invite');app.exit(0);return;
 }
 if(input.mode==='relay-own-content-issue'){
  assert.equal(process.env.GITHUB_ACTIONS,'true');
  assert.equal(process.env.CI,'true');
  assert.equal(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E,'1');
  assert.equal(process.env.PAWTALK_FRIENDS_MANAGED_DM03_QA,'1');
  assert.match(input.cutoverDigest,/^[a-f0-9]{64}$/);
  assert.equal(typeof input.reviewText,'string');
  const terms=JSON.parse(input.reviewText);
  assert.equal(JSON.stringify(terms),input.reviewText);
  assert.equal(terms.category,'content-transfer-v2');
  const digest=permanentOwnDevicePairDigest(terms);
  assert.match(digest,/^[a-f0-9]{64}$/);
  assert.equal(input.votes?.length,2);
  const confirmations=input.votes.map(code=>{
   const exported=JSON.parse(code);
   assert.equal(exported.version,1);
   assert.equal(JSON.stringify(exported.terms),input.reviewText);
   assert.equal(exported.vote?.digest,digest);
   return exported.vote;
  }).sort((a,b)=>a.deviceId.localeCompare(b.deviceId));
  assert.deepEqual(confirmations.map(vote=>vote.deviceId),terms.deviceIds);
  const record=(await client.registry())[0];assert.ok(record);
  const connection=await client.openStoredProtectedRuntime(record.serverId);
  assert.equal(connection.cutoverDigest,input.cutoverDigest);
  const access=await client.readProtectedRelayOperator(connection,()=>true);
  assert.ok(access);
  assert.equal(access.relayId,terms.relayId);
  assert.equal(access.generationId,terms.generationId);
  const now=Date.now();
  const review={kind:'issue',openedAtMs:now,validUntilMs:now+20_000,
   terms,reviewedDigest:digest,confirmations};
  const receipt=await client.changeProtectedRelayOwnDevicePair(connection,access,review,
   {operationId:randomBytes(32).toString('hex'),requireCurrent:()=>true,
    signal:new AbortController().signal});
  assert.equal(receipt.approvalDigest,digest);
  assert.equal(receipt.revoked,false);
  await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify({status:'issued',
   approvalDigest:digest,revisions:receipt.revisions,headRevision:receipt.head.revision}),{mode:0o600});
  console.log('PASS protected permanent own-device content pair issued');app.exit(0);return;
 }
 let state;
 if(input.mode==='join'||input.mode==='audio-new'){
  state=await client.join(input.address,'same-name','Synthetic native PC');
  await client.send(state.serverId,state.channels.find(channel=>channel.kind==='text'&&channel.protected).id,{text:fixtureText});
 }else{
  const record=(await client.registry())[0];assert.ok(record,'native client lost its protected membership');
  state=await client.connect({...record,...(input.address?{address:input.address}:{})});await client.remember(client.connections.get(state.serverId));
 }
 assert.equal(state.self.role,'admin');
 const page=await client.messages(state.serverId,state.channels.find(channel=>channel.kind==='text'&&channel.protected).id);
 assert.ok(page.messages.some(message=>message.content.text===fixtureText),'encrypted message lost after host lifecycle');
 if(input.mode==='audio'||input.mode==='audio-new'){
  const guest=createClient(path.join(profile,'guest-credentials')),saved=await guest.registry();
  if(saved.length)await guest.connect(saved[0]);else await guest.join(await client.invite(state.serverId,'single'),'same-name','Synthetic guest PC');
 }
 const result={serverId:state.serverId,profile,address:client.connections.get(state.serverId).address,
  deviceId:(await client.identity()).deviceId};
 await fs.writeFile(process.env.PAWTALK_APP_TEST_OUTPUT,JSON.stringify(result),{mode:0o600});
 console.log('PASS native OS-protected API 2 client: '+input.mode);app.exit(0);
}).catch(error=>{
 if(process.env.PAWTALK_FRIENDS_MANAGED_RELAY_E2E==='1')
  console.error('MANAGED_RELAY_CLIENT_RESPONSE',JSON.stringify({code:error.code??null,status:error.status??null,
   responseBytes:error.responseBytes??null,responseContentType:error.responseContentType??null}));
 console.error(error.stack);app.exit(1);
});
