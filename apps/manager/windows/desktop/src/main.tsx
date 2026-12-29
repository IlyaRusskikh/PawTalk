import React,{useEffect,useState,useRef} from 'react';
import {createRoot} from 'react-dom/client';
import words from '../strings.json';
import logo from '../../../../client/windows/assets/server.svg';
import {RelayOverviewPage} from './RelayOverview';
import './style.css';

type Values=Record<string,string>;
type View={initialized?:boolean|null;state:string;language:'ru'|'en';busy:string|null;operations?:string[];version:string;update:{status:string;version?:string};error?:string};
type BackupArchiveStatus='community'|'checkpoint-required'|'unverified';
type Snapshot={setupRequired?:boolean;initialized:boolean|null;serverLocal?:boolean;values:Values;serverVersion:string;managerVersion:string;backups:{name:string;created:number}[];backupArchiveStatus?:BackupArchiveStatus;update:View['update'];serverUpdate?:View['update']};
declare global{interface Window{manager:{ready():void;status():Promise<View>;perform(action:string,payload?:unknown):Promise<any>;language(value:string):Promise<void>;hideWindow():Promise<void>;onStatus(callback:(value:View)=>void):()=>void}}}
const fields=['PAWTALK_PUBLIC_IP','PAWTALK_PORT','PAWTALK_CHAT_MAX_MB','PAWTALK_SERVER_AUTO_UPDATE','PAWTALK_MANAGER_AUTO_UPDATE','PAWTALK_LANGUAGE'];
function Icon({name,size=20}:{name:string;size?:number}){
 const shapes:Record<string,React.ReactNode>={overview:<><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></>,network:<><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z"/></>,security:<><path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 12 3 3 5-6"/></>,updates:<><path d="M20 8a8 8 0 0 0-14-3L3 8m0-5v5h5M4 16a8 8 0 0 0 14 3l3-3m0 5v-5h-5"/></>,backups:<><path d="M4 7h16v13H4Z"/><path d="M3 3h18v4H3ZM9 11h6"/></>,diagnostics:<><path d="M3 12h4l3-8 4 16 3-8h4"/></>,copy:<><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V4H4v12h4"/></>,key:<><circle cx="8" cy="9" r="5"/><path d="m12 13 8 8m-5-5 3-3m-1 5 3-3"/></>,server:<><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h5M12 17.5h5"/></>,power:<><path d="M12 2v10M6 5a9 9 0 1 0 12 0"/></>,arrow:<path d="m9 5 7 7-7 7"/>,check:<path d="m5 12 4 4L19 6"/>,close:<path d="m6 6 12 12M6 18 18 6"/>,clock:<><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>};
 return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{shapes[name]||shapes.server}</svg>;
}
function App(){
 const [view,setView]=useState<View>({state:'unavailable',language:'ru',busy:null,version:'',update:{status:'idle'}});
 const [snapshot,setSnapshot]=useState<Snapshot|null>(null),[draft,setDraft]=useState<Values>({}),[tab,setTab]=useState('overview');
 const [operationPage,setOperationPage]=useState('overview'),[messagePage,setMessagePage]=useState('overview');
 const [error,setError]=useState(''),[notice,setNotice]=useState(''),[loading,setLoading]=useState(true),[detail,setDetail]=useState<any>(null),[logs,setLogs]=useState<string|null>(null);
 const [setupSource,setSetupSource]=useState<'local'|'published'>('local'),[setupPackage,setSetupPackage]=useState<{id:string;version:string;sha256:string;verified:boolean}|null>(null);
 const [confirm,setConfirm]=useState<{title:string;body:string;details?:string;run:()=>Promise<void>}|null>(null);
 const dictionary=words[view.language],t=(key:string):string=>(dictionary as any)[key]||dictionary.failed;
 const operations=view.operations||(view.busy?[view.busy]:[]);
 const checking=(name:string)=>operations.includes(name);
 const operationTab=(name:string)=>name.includes('update')||name.includes('server-package')?'updates':name.startsWith('backup')?'backups':['diagnostics','logs'].includes(name)?'diagnostics':name==='apply'?operationPage:'overview';
 const busy=!!view.busy||loading,pending=['starting','stopping'].includes(view.state);
 const dirty=!!snapshot&&fields.some(key=>draft[key]!==snapshot.values[key]);
 const update=(key:string,value:string)=>setDraft(old=>({...old,[key]:value}));
 async function load(){setLoading(true);setError('');setMessagePage(tab);try{const value=await window.manager.perform('snapshot');setSnapshot(value);setDraft(value.values);}catch(e){setError((e as Error).message);}finally{setLoading(false);}}
 useEffect(()=>{window.manager.ready();void window.manager.status().then(setView);const off=window.manager.onStatus(value=>{setView(value);if(value.error)setError(value.error);});void load();return off;},[]);
 useEffect(()=>{document.documentElement.lang=view.language;},[view.language]);
 useEffect(()=>{if(!snapshot&&error==='busy'){const timer=setTimeout(()=>void load(),1000);return()=>clearTimeout(timer);}},[snapshot,error,loading]);
 async function action(name:string,payload:unknown={},message=''){
  setOperationPage(tab);setMessagePage(tab);setError('');setNotice('');
  try{
   const value=await window.manager.perform(name,payload);
   if(value?.values){setSnapshot(value);setDraft(value.values);}
   if(name==='check-server-updates')setSnapshot(old=>old?{...old,serverUpdate:value}:old);
   if(message){setMessagePage(tab);setNotice(t(message));}
   return value;
  }catch(e){
   const code=(e as Error).message;
   const status=code==='backupRelayCheckpointRequired'?'checkpoint-required':code==='backupRelayEnrollmentUnverified'?'unverified':undefined;
   if(status)setSnapshot(old=>old?{...old,backupArchiveStatus:status}:old);
   setMessagePage(tab);
   if(tab!=='backups'||!status)setError(code);
   throw e;
  }
 }
 async function refreshBackupArchiveStatus(){
  setError('');setMessagePage('backups');
  try{
   const value=await window.manager.perform('snapshot');
   setSnapshot(old=>old?{...old,backupArchiveStatus:value.backupArchiveStatus}:old);
  }catch(e){
   setSnapshot(old=>old?{...old,backupArchiveStatus:'unverified'}:old);
   setError((e as Error).message);
  }
 }
 async function selectPackage(){try{const pack=await action('select-server-package');if(!pack)return;if(snapshot?.setupRequired){setSetupPackage(pack);return;}setConfirm({title:'installLocalTitle',body:'',details:`${t('packageVersion')}: ${pack.version}. ${pack.verified?t('packageVerified'):t('packageUnverified')} SHA-256: ${pack.sha256}. ${t('packageInstallWarning')}`,run:async()=>{await action('install-server-package',{id:pack.id},'packageInstalled');}});}catch{}}
 const run=(name:string,payload:unknown={},message='')=>void action(name,payload,message).catch(()=>{});
 const ask=(title:string,body:string,run:()=>Promise<void>,details?:string)=>setConfirm({title,body,run,details});
 async function setup(){if(!snapshot)return;setError('');setMessagePage(tab);
  const values=Object.fromEntries(fields.map(key=>[key,draft[key]||''])),ip=values.PAWTALK_PUBLIC_IP.split('.'),port=Number(values.PAWTALK_PORT),limit=Number(values.PAWTALK_CHAT_MAX_MB);
  if(ip.length!==4||ip.some(part=>!(/^(0|[1-9][0-9]{0,2})$/.test(part))||Number(part)>255)||!Number.isInteger(port)||port<1024||port>65532||!Number.isInteger(limit)||limit<0||limit>1048576){setError('invalid');return;}
  const details=setupSource==='local'?`${t('packageVersion')}: ${setupPackage?.version}. ${setupPackage?.verified?t('packageVerified'):t('packageUnverified')} SHA-256: ${setupPackage?.sha256}. ${t('packageInstallWarning')}`:t('setupPublishedConfirm');
  setConfirm({title:'setupTitle',body:'',details,run:async()=>{await action('setup-server',{source:setupSource,id:setupSource==='local'?setupPackage?.id:null,expected:snapshot.values,values},'setupReady');setSetupPackage(null);}});
 }
 async function save(){setMessagePage(tab);if(!snapshot)return;const values=Object.fromEntries(fields.map(key=>[key,draft[key]||'']));
  const ip=values.PAWTALK_PUBLIC_IP.split('.'),port=Number(values.PAWTALK_PORT),limit=Number(values.PAWTALK_CHAT_MAX_MB);
  if(ip.length!==4||ip.some(part=>!(/^(0|[1-9][0-9]{0,2})$/.test(part))||Number(part)>255)||!Number.isInteger(port)||port<1024||port>65532||!Number.isInteger(limit)||limit<0||limit>1048576){setError('invalid');return;}
  const commit=async()=>{await action('apply',{expected:snapshot.values,values},'saved');};
  const runtime=['PAWTALK_PUBLIC_IP','PAWTALK_PORT','PAWTALK_CHAT_MAX_MB'].some(key=>values[key]!==snapshot.values[key]);
  if(runtime&&view.state==='running')ask('restartTitle','restartBody',commit);else await commit().catch(()=>{});
 }
 const Toggle=({field,label,hint}:{field:string;label:string;hint:string})=><label className="toggle-row"><span><strong>{t(label)}</strong><small>{t(hint)}</small></span><input type="checkbox" role="switch" checked={draft[field]==='true'} disabled={busy} onChange={e=>update(field,String(e.target.checked))}/></label>;
 const tabs=['overview','relay','network','security','updates','backups','diagnostics'];
 const availableDuringSetup=['overview','relay','diagnostics'];
 const stateLabels:Record<string,string>=dictionary.states;
 const communityStatus=Object.hasOwn(stateLabels,view.state)?stateLabels[view.state]:stateLabels.unavailable;
 const title=view.state==='running'?'runningTitle':view.state==='stopped'?'stoppedTitle':pending?'pendingTitle':'unavailableTitle';
 const hint=view.state==='running'?'runningHint':view.state==='stopped'?'stoppedHint':pending?'pendingHint':'unavailableHint';
 const diagnosticPage=tab==='diagnostics'&&<div className="page-stack"><section className="card"><div className="modal-actions"><button className="primary" disabled={busy} onClick={()=>void action('diagnostics').then(setDetail).catch(()=>{})}>{t('checkHealth')}</button><button className="secondary" disabled={busy} onClick={()=>void action('logs').then(value=>setLogs(value.text)).catch(()=>{})}>{t('showLogs')}</button></div>{detail&&<dl className="diagnostic-grid"><dt>{t('status')}</dt><dd>{detail.running?t('yes'):t('no')}</dd><dt>{t('managerService')}</dt><dd>{detail.managerRunning?t('yes'):t('no')}</dd><dt>{t('freeSpace')}</dt><dd>{detail.freeMiB} MiB</dd></dl>}</section>{logs!==null&&<section className="card"><h2>{t('showLogs')}</h2><pre className="logs">{logs||t('noLogs')}</pre></section>}</div>;
 return <div className="manager-app">
  <header className="titlebar"><img src={logo} width="24" height="24" alt=""/><span>PawTalk <b>Server Manager</b></span></header>
  <aside className="sidebar"><div className="sidebar-brand"><div className="brand-icon"><Icon name="server" size={26}/></div><strong>PawTalk Server<small>{t('room')}</small></strong></div><nav aria-label={t('app')}>{tabs.map(key=><button key={key} className={tab===key?'selected':''} onClick={()=>setTab(key)} disabled={!!snapshot?.setupRequired&&!availableDuringSetup.includes(key)} aria-current={tab===key?'page':undefined}><Icon name={key==='relay'?'network':key}/>{t(key)}{key==='updates'&&view.update.status==='available'&&<i className="nav-dot"/>}</button>)}</nav><div className="sidebar-bottom"><span className={`status-dot ${view.state}`}/><span>{communityStatus}</span><button className="icon-button" aria-label={t('hideWindow')} title={t('hideWindow')} onClick={()=>void window.manager.hideWindow()}><Icon name="arrow" size={16}/></button></div><div className="sidebar-version">Manager {view.version}</div></aside>
  <main><div className="page-heading"><div><span className="eyebrow">PAWTALK / SERVER</span><h1>{t(tab)}</h1><p>{t(tab==='overview'?'subtitle':tab==='relay'?'relayIntro':tab==='network'?'networkIntro':tab==='backups'?'backupIntro':tab==='diagnostics'?'diagnosticsIntro':tab==='security'?'e2eeHint':'updateSecurity')}</p></div><label className="language-select"><span className="sr-only">{t('language')}</span><select value={view.language} onChange={e=>{void window.manager.language(e.target.value);update('PAWTALK_LANGUAGE',e.target.value);}}><option value="ru">Русский</option><option value="en">English</option></select></label></div>
   {error&&messagePage===tab&&<div className="banner error" role="alert"><div><strong>{t(error)}</strong>{error==='conflict'&&<button onClick={()=>void load()}>{t('reload')}</button>}</div><button className="icon-button" aria-label={t('close')} onClick={()=>setError('')}><Icon name="close" size={16}/></button></div>}
   {notice&&messagePage===tab&&<div className="banner success" role="status"><Icon name="check"/>{notice}</div>}
   {operations.some(name=>!['snapshot','relay-overview','relay-warning-settings','relay-intake','relay-operations'].includes(name)&&operationTab(name)===tab)&&<div className="operation" role="status"><span className="spinner"/><div><strong>{t(operations.some(name=>operationTab(name)===tab&&name.includes('check-')&&name.includes('update'))?'checkingUpdates':view.busy==='apply'?'saving':'working')}</strong><small>{t('workingHint')}</small></div></div>}
   {tab==='relay'?<RelayOverviewPage communityStatus={communityStatus} blocked={busy} language={view.language} t={t} openDiagnostics={()=>setTab('diagnostics')} confirmIntake={ask}/>:loading?<section className="card empty"><span className="spinner"/><h2>{t('loading')}</h2><p>{t('grant')}</p></section>:!snapshot?<section className="card empty"><Icon name="server" size={36}/><h2>{t('unavailableTitle')}</h2><p>{t('grant')}</p><button className="primary" onClick={()=>void load()}>{t('retry')}</button></section>:snapshot.setupRequired&&tab!=='diagnostics'?<form className="first-setup" noValidate onSubmit={event=>{event.preventDefault();void setup();}}><div className="page-stack">
    <section className="card"><h2>{t('setupTitle')}</h2><p>{t('setupIntro')}</p><div className="setup-sources"><label><input type="radio" name="setup-source" checked={setupSource==='local'} disabled={busy} onChange={()=>setSetupSource('local')}/><span>{t('setupLocal')}</span></label><label><input type="radio" name="setup-source" checked={setupSource==='published'} disabled={busy} onChange={()=>setSetupSource('published')}/><span>{t('setupPublished')}</span></label></div>
    {setupSource==='local'?<div className="setup-package"><button type="button" className="secondary" disabled={busy} onClick={()=>void selectPackage()}>{t('selectServerPackage')}</button>{setupPackage&&<p><strong>{t('packageVersion')}: {setupPackage.version}</strong><br/>{setupPackage.verified?t('packageVerified'):t('packageUnverified')}<br/><code>SHA-256: {setupPackage.sha256}</code></p>}</div>:<p className="callout">{t('setupPublishedHint')}</p>}</section>
    <section className="card"><h2>{t('network')}</h2><div className="form-fields"><label>{t('ip')}<input value={draft.PAWTALK_PUBLIC_IP||''} disabled={busy} onChange={event=>update('PAWTALK_PUBLIC_IP',event.target.value)}/></label><label>{t('port')}<input type="number" min="1024" max="65532" value={draft.PAWTALK_PORT||'18443'} disabled={busy} onChange={event=>update('PAWTALK_PORT',event.target.value)}/><small>{t('portsHint')}</small></label><label>{t('historyLimit')}<input type="number" min="0" max="1048576" value={draft.PAWTALK_CHAT_MAX_MB||'128'} disabled={busy} onChange={event=>update('PAWTALK_CHAT_MAX_MB',event.target.value)}/></label></div></section>
    <section className="card"><h2>{t('mandatoryE2EE')}</h2><p>{t('e2eeHint')}</p>{Toggle({field:'PAWTALK_SERVER_AUTO_UPDATE',label:'autoServer',hint:'autoServerHint'})}{Toggle({field:'PAWTALK_MANAGER_AUTO_UPDATE',label:'autoManager',hint:'autoManagerHint'})}</section>
    <div className="modal-actions"><button className="primary" disabled={busy||(setupSource==='local'&&!setupPackage)}>{t('setupInstall')}</button></div>
   </div></form>:<>
   {tab==='overview'&&<div className="page-stack"><section className={`server-hero ${view.state}`}><div className="hero-top"><div className="hero-server"><Icon name="server" size={32}/></div><span className="status-pill"><i className={`status-dot ${view.state}`}/>{(dictionary.states as any)[view.state]||dictionary.states.unavailable}</span></div><h2>{t(title)}</h2><p>{t(hint)}</p><button className={view.state==='running'?'secondary':'primary'} disabled={busy||pending||view.state==='unavailable'} onClick={()=>run(view.state==='running'?'stop':'start')}><Icon name="power" size={17}/>{t(view.state==='running'?'stop':'start')}</button></section>
    <section className="card access-card"><div className="section-heading"><span className="section-icon"><Icon name="key"/></span><div><h2>{t('initialAdmin')}</h2><p>{t((view.initialized??snapshot.initialized)===true?'alreadyInitialized':(view.initialized??snapshot.initialized)===false?'initialAdminHint':'admissionUnavailable')}</p></div></div><div className="modal-actions"><button className="primary" disabled={busy||(view.initialized??snapshot.initialized)!==false} onClick={()=>run('copy-initial-admin',{},'initialAdminCopied')}><Icon name="copy" size={16}/>{t('createInitialAdmin')}</button></div></section>
    <div className="form-grid summary-grid"><section className="card"><span className="eyebrow">{t('roomAddress')}</span><strong className="address">{snapshot.values.PAWTALK_PUBLIC_IP}<span>:{snapshot.values.PAWTALK_PORT}</span></strong><button className="text-button" onClick={()=>setTab('network')}>{t('network')} <Icon name="arrow" size={14}/></button></section><section className="card"><span className="eyebrow">{t('versions')}</span><div className="version-row"><span>Server</span><b>{snapshot.serverVersion}</b><span>Manager</span><b>{view.version}</b></div><small>{t('clientIndependent')}</small></section></div></div>}
   {tab==='network'&&<form noValidate onSubmit={e=>{e.preventDefault();void save();}}><section className="card"><div className="form-fields"><label>{t('ip')}<input required value={draft.PAWTALK_PUBLIC_IP||''} onChange={e=>update('PAWTALK_PUBLIC_IP',e.target.value)} placeholder="203.0.113.10" disabled={busy}/></label><label>{t('port')}<input required type="number" min="1024" max="65532" value={draft.PAWTALK_PORT||''} onChange={e=>update('PAWTALK_PORT',e.target.value)} disabled={busy}/><small>{t('portsHint')}</small></label></div><div className="port-chips"><span>TCP {draft.PAWTALK_PORT}</span><span>TCP {Number(draft.PAWTALK_PORT)+1}</span><span>UDP {Number(draft.PAWTALK_PORT)+2}</span></div><p className="callout">{t('networkWarning')}</p></section><SaveFooter dirty={dirty} busy={busy} t={t}/></form>}
   {tab==='security'&&<form noValidate onSubmit={e=>{e.preventDefault();void save();}}><div className="page-stack"><section className="card"><div className="section-heading"><span className="section-icon"><Icon name="security"/></span><div><h2>{t('mandatoryE2EE')}</h2><p>{t('e2eeHint')}</p></div></div></section><section className="card"><h2>{t('history')}</h2><div className="form-fields"><label>{t('historyLimit')}<input required type="number" min="0" max="1048576" value={draft.PAWTALK_CHAT_MAX_MB||'0'} onChange={e=>update('PAWTALK_CHAT_MAX_MB',e.target.value)} disabled={busy}/><small>{t('historyHint')}</small></label></div></section></div><SaveFooter dirty={dirty} busy={busy} t={t}/></form>}
   {tab==='updates'&&<form noValidate onSubmit={e=>{e.preventDefault();void save();}}><div className="page-stack"><section className="card"><div className="section-heading"><span className="section-icon"><Icon name="updates"/></span><div><h2>Server Manager <span className="version-label">{view.version}</span></h2><p>{view.update.status==='available'?t('updateAvailable')+' '+view.update.version:t(view.update.status==='installing'?'updateInstalling':view.update.status==='check-failed'?'updateFailed':view.update.status==='current'?'updateCurrent':'updateIdle')}</p></div></div>{Toggle({field:'PAWTALK_MANAGER_AUTO_UPDATE',label:'autoManager',hint:'autoManagerHint'})}<div className="modal-actions update-actions"><button type="button" className="secondary" disabled={busy||checking('check-updates')} onClick={()=>run('check-updates')}>{t('checkUpdates')}</button>{view.update.status==='available'&&<button type="button" className="primary" disabled={busy} onClick={()=>run('install-manager-update')}>{t('installUpdate')}</button>}</div></section><section className="card"><h2>Server <span className="version-label">{snapshot.serverVersion}{snapshot.serverLocal?' · '+t('localBuild'):''}</span></h2>{Toggle({field:'PAWTALK_SERVER_AUTO_UPDATE',label:'autoServer',hint:'autoServerHint'})}<p>{snapshot.serverUpdate?.status==='available'?t('updateAvailable')+' '+snapshot.serverUpdate.version:t(snapshot.serverUpdate?.status==='current'?'updateCurrent':snapshot.serverUpdate?.status==='check-failed'?'updateFailed':'updateIdle')}</p><div className="modal-actions update-actions"><button type="button" className="secondary" disabled={busy||checking('check-server-updates')} onClick={()=>run('check-server-updates')}>{t('checkUpdates')}</button>{snapshot.serverUpdate?.status==='available'&&<button type="button" className="primary" disabled={busy} onClick={()=>ask('updateServerTitle','updateServerBody',async()=>{await action('install-server-update');})}>{t('installUpdate')}</button>}</div><div className="update-actions"><button type="button" className="secondary" disabled={busy} onClick={()=>void selectPackage()}>{t('selectServerPackage')}</button><p>{t('localPackageHint')}</p></div></section></div><SaveFooter dirty={dirty} busy={busy} t={t}/></form>}
   {tab==='backups'&&<section className="card backups-card">
    <div className="section-heading between"><h2>{t('backups')}</h2>
     {snapshot.backupArchiveStatus==='community'&&<button className="primary" disabled={busy} onClick={()=>run('backup-create',{},'backupCreated')}><Icon name="backups" size={17}/>{t('createBackup')}</button>}
    </div>
    {snapshot.backupArchiveStatus!=='community'&&<div className="section-heading between">
     <p role="status">{t(snapshot.backupArchiveStatus==='checkpoint-required'?'backupRelayCheckpointRequired':'backupRelayEnrollmentUnverified')}</p>
     <div className="modal-actions">
      <button className="secondary" disabled={busy} onClick={()=>void refreshBackupArchiveStatus()}>{t('retry')}</button>
      <button className="secondary" onClick={()=>setTab('relay')}>{t('backupOpenRelayStatus')}</button>
     </div>
    </div>}
    {!snapshot.backups.length?<div className="empty-inline"><Icon name="clock" size={30}/><p>{t(snapshot.backupArchiveStatus==='community'?'noBackups':'noCommunityBackups')}</p></div>:
     <div className="backup-list">{snapshot.backups.map(backup=>{
      const date=new Intl.DateTimeFormat(view.language,{dateStyle:'medium',timeStyle:'short'}).format(backup.created*1000);
      return <div className="backup-row" key={backup.name}><Icon name="backups"/>
       <div className="backup-info"><strong>{date}</strong><small>{backup.name}</small></div>
       <div className="modal-actions">
        {snapshot.backupArchiveStatus==='community'&&<button className="secondary" disabled={busy} onClick={()=>ask('restoreTitle','restoreBody',async()=>{await action('backup-restore',{name:backup.name},'restored');})}>{t('restoreBackup')}</button>}
        <button className="secondary danger" disabled={busy} onClick={()=>setConfirm({title:'deleteBackupTitle',body:'',details:`${t('deleteBackupBody')} ${date} · ${backup.name}`,run:async()=>{await action('backup-delete',{name:backup.name},'backupDeleted');}})}>{t('deleteBackup')}</button>
       </div>
      </div>;
     })}</div>}
   </section>}

   {diagnosticPage}
   </>}
  </main>
  {confirm&&<ConfirmDialog title={t(confirm.title)} body={confirm.details??t(confirm.body)} cancel={t('cancel')} proceed={t('confirm')} onClose={()=>setConfirm(null)} onConfirm={()=>{const task=confirm.run;setConfirm(null);void task().catch(()=>{});}}/>}
 </div>;
}
function ConfirmDialog({title,body,cancel,proceed,onClose,onConfirm}:{title:string;body:string;cancel:string;proceed:string;onClose():void;onConfirm():void}){const dialog=useRef<HTMLDialogElement>(null);useEffect(()=>{dialog.current?.showModal();},[]);return <dialog ref={dialog} aria-labelledby="confirm-title" className="confirm-dialog" onCancel={e=>{e.preventDefault();onClose();}}><h2 id="confirm-title">{title}</h2><p>{body}</p><div className="modal-actions"><button className="secondary" autoFocus onClick={onClose}>{cancel}</button><button className="primary" onClick={onConfirm}>{proceed}</button></div></dialog>;}
function SaveFooter({dirty,busy,t}:{dirty:boolean;busy:boolean;t:(key:string)=>string}){return <footer className="save-footer"><span>{t(dirty?'unsaved':'ready')}</span><button type="submit" className="primary" disabled={!dirty||busy}><Icon name="check" size={17}/>{t('save')}</button><small>{t('restartWarning')}</small></footer>;}
createRoot(document.getElementById('root')!).render(<App/>);
