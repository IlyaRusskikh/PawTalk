// Synthetic management transport; renderer and Chromium controls are real.
const {contextBridge}=require('electron');
let view={initialized:false,state:'stopped',language:'ru',busy:null,version:'0.4.0',update:{status:'available',version:'0.5.0'}};
let values={PAWTALK_PUBLIC_IP:'203.0.113.10',PAWTALK_PORT:'18443',PAWTALK_CHAT_MAX_MB:'128',PAWTALK_SERVER_AUTO_UPDATE:'false',PAWTALK_MANAGER_AUTO_UPDATE:'false',PAWTALK_LANGUAGE:'ru',PAWTALK_UPDATE_PROXY:'true',PAWTALK_BACKUP_KEEP:'5'};
let setupRequired=new URL(location.href).searchParams.has('setup');if(setupRequired){view.state='not-configured';view.language=new URL(location.href).searchParams.get('lang')||'ru';values.PAWTALK_LANGUAGE=view.language;}
const listeners=new Set(),calls=[];let failure='',hold=false,holdAction='apply',release,startupBusy=1;
let serverUpdate={status:'idle'},backups=[{name:'backup-0123456789ab',created:1794448800}];
let relayOverview=null,liveRelay=false;
let relayOperations={currentObservation:'unavailable',windows:[]};
let resetProgress={status:'none'},resetProposal=null;
let backupArchiveStatus='community';
const emit=()=>listeners.forEach(fn=>fn({...view,operations:[...(view.busy?[view.busy]:[]),...(view.operations||[])]}));
const snapshot=()=>({setupRequired,initialized:view.initialized,values:{...values},serverVersion:'0.10.1',managerVersion:'0.4.0',update:view.update,serverUpdate,backups:backups.map(value=>({...value})),...(backupArchiveStatus===undefined?{}:{backupArchiveStatus})});
contextBridge.exposeInMainWorld('manager',{
 ready:()=>{},
 status:async()=>({...view,operations:[...(view.busy?[view.busy]:[]),...(view.operations||[])]}),
 language:async language=>{view.language=language;emit();},
 hideWindow:async()=>calls.push({action:'hide-window'}),
 onStatus:fn=>{listeners.add(fn);return()=>listeners.delete(fn);},
 perform:async(action,payload={})=>{
  calls.push({action,payload});const checking=['check-updates','check-server-updates'].includes(action);if(checking)view.operations=[...(view.operations||[]),action];else view.busy=action;emit();
  try{
   if(hold&&action===holdAction){hold=false;await new Promise(resolve=>release=resolve);}
   if(failure){const code=failure;failure='';throw Error(code);}
   if(action==='snapshot'){if(startupBusy-->0)throw Error('busy');return snapshot();}
   if(action==='relay-overview'){
    if(liveRelay)return {...relayOverview,runtimeObservation:{...relayOverview.runtimeObservation,observedAtMs:Date.now()}};
    return relayOverview??{hostState:setupRequired?'not-installed':'not-configured',recovery:{available:true,current:null,lastConfirmed:null}};
   }
   if(action==='relay-operations')return relayOperations;
   if(action==='relay-reset-progress')return resetProgress;
   if(action==='relay-reset-proposal'){
    if(!resetProposal)throw Error('unavailable');
    return resetProposal;
   }
   if(action==='relay-reset-confirm'){
    const pending=resetProgress.status==='pending';
    if(payload.action!==(pending?'continue':'confirm') || payload.proposal!==(pending?resetProgress.proposal:resetProposal?.proposal) ||
       payload.operation!==(pending?resetProgress.operation:''))throw Error('conflict');
    resetProgress={status:'completed',proposal:payload.proposal,operation:pending?payload.operation:'b'.repeat(64),generation:'c'.repeat(64)};
    return resetProgress;
   }
   if(action==='relay-intake'){
    const selected=relayOverview?.intakeControl;
    if(!selected||!Object.keys(selected).every(key=>selected[key]===payload[key]))throw Error('conflict');
    const paused=payload.action==='pause',mode=paused?'paused-ingress':'running';
    relayOverview={...relayOverview,
      intakeControl:{...selected,action:paused?'resume':'pause',headToken:(paused?'e':'f').repeat(64)},
      runtimeObservation:{...relayOverview.runtimeObservation,
        state:{...relayOverview.runtimeObservation.state,desiredMode:mode,appliedMode:mode}}};
    return {mode,changed:true,runtimeId:selected.runtimeId};
   }
   if(action==='relay-warning-settings'){
    const current=relayOverview?.warningSettings;
    if(!current||!Object.keys(current).every(key=>current[key]===payload.expected?.[key]))throw Error('conflict');
    relayOverview={...relayOverview,warningSettings:payload.values};
    return {warningSettings:payload.values};
   }
   if(action==='setup-server'){setupRequired=false;view.state='running';values={...values,...payload.values};return snapshot();}
   if(action==='apply'){values={...values,...payload.values};return snapshot();}
   if(action==='start'||action==='stop'){view.state=action==='start'?'running':'stopped';return true;}
   if(action==='check-updates'){view.update={status:'available',version:'0.5.0'};return view.update;}
   if(action==='check-server-updates'){serverUpdate={status:'available',version:'0.10.2'};return serverUpdate;}
   if(action==='select-server-package')return {id:'a'.repeat(64),version:'0.10.1',sha256:'a'.repeat(64),verified:false,size:100};
   if(action==='install-server-package')return {...snapshot(),serverLocal:true};
   if(action==='install-manager-update'){view.update={status:'installing',version:'0.5.0'};return view.update;}
   if(action==='copy-initial-admin')return {copied:true};
   if(action==='backup-create'){if(!backups.length)backups.push({name:'backup-0123456789ab',created:1794448800});return {...snapshot(),name:'backup-0123456789ab'};}
   if(action==='backup-delete'){backups=backups.filter(value=>value.name!==payload.name);return snapshot();}
   if(action==='backup-restore'||action==='install-server-update')return snapshot();
   if(action==='diagnostics')return {running:view.state==='running',managerRunning:true,freeMiB:2048};
   if(action==='logs')return {text:'Synthetic server health check passed.'};
   throw Error('invalid');
  }finally{if(checking)view.operations=(view.operations||[]).filter(value=>value!==action);else view.busy=null;emit();}
 }
});
contextBridge.exposeInMainWorld('managerFixture',{
 calls:()=>calls,
 state:value=>{view={...view,...value};emit();},
 relay:value=>{relayOverview=value;liveRelay=false;},
 relayOperations:value=>{relayOperations=value;},
 reset:value=>{resetProgress=value.progress;resetProposal=value.proposal??null;},
 liveRelay:value=>{relayOverview=value;liveRelay=true;},
 backupArchive:status=>{backupArchiveStatus=status;},
 failNext:code=>failure=code,
 holdNext:(action='apply')=>{hold=true;holdAction=action;},
 release:()=>release?.(),
});
