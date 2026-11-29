// Local builds never publish. Python is private to Manager; users install no runtime.
import {cp,mkdir,readFile,writeFile,rm,chmod,realpath} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import path from 'node:path';
import os from 'node:os';
import { stageManagerSource } from '../../../../tooling/build/manager-layout.mjs';
const root=path.resolve(import.meta.dirname,'../../../..');
const options=process.argv.slice(2);
if(options.length>1||options.some(arg=>!['--runtime-only','--tui-only'].includes(arg)))throw Error('Supported options: --runtime-only or --tui-only');
const runtimeOnly=options.includes('--runtime-only');
const tuiOnly=options.includes('--tui-only');
if(process.platform!=='win32')throw Error('Build Windows Manager on Windows');
const output=path.join(root,'release/manager');
const stage=path.join(output,tuiOnly?'windows-tui':'windows');
await mkdir(output,{recursive:true});
const resolvedStage=await realpath(stage).catch(error=>{if(error.code!=='ENOENT')throw error;return stage;});
if(path.dirname(resolvedStage)!==output||resolvedStage!==stage||await realpath(output)!==output)throw Error('Unsafe generated staging directory');
await rm(stage,{recursive:true,force:true});
await mkdir(path.join(stage,'runtime'),{recursive:true});
const run=(cmd,args,cwd=root)=>execFileSync(cmd,args,{cwd,stdio:'inherit',windowsHide:true});
const go=process.env.PAWTALK_GO||'go';
const trayArgs=['-trimpath','-ldflags=-H=windowsgui','-o'];
let nativeGo=true;
try{execFileSync(go,['version'],{windowsHide:true,stdio:'ignore'});}catch{nativeGo=false;}
if(nativeGo){
 run(go,['build','-trimpath','-o',path.join(stage,'pawtalkctl.exe'),'.'],path.join(root,'apps/manager/windows/service'));
 if(!tuiOnly)run(go,['build',...trayArgs,path.join(stage,'pawtalk-server-tray.exe'),'.'],path.join(root,'apps/manager/windows/service'));
}else{
 const commands=['go build -trimpath -o /out/pawtalkctl.exe .'];
 if(!tuiOnly)commands.push(`go build ${trayArgs.join(' ')} /out/pawtalk-server-tray.exe .`);
 commands.push('cp /usr/local/go/LICENSE /out/GO-LICENSE','cp /go/pkg/mod/golang.org/x/sys@v0.49.0/LICENSE /out/X-SYS-LICENSE');
 run('docker',['run','--rm','--mount',`type=bind,source=${path.join(root,'apps/manager/windows/service')},target=/src,readonly`,'--mount',`type=bind,source=${stage},target=/out`,'--mount','type=volume,source=pawtalk-go-mod,target=/go/pkg/mod','--mount','type=volume,source=pawtalk-go-build,target=/root/.cache/go-build','-w','/src','-e','GOOS=windows','-e','GOARCH=amd64','-e','CGO_ENABLED=0','golang:1.27.3-alpine','sh','-c',commands.join(' && ')]);
}
await cp(path.join(root,'apps/client/windows/assets/server.ico'),path.join(stage,'server.ico'));
const pythonVersion='3.14.10';
const expected='90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159';
const archive=path.join(os.tmpdir(),`pawtalk-python-${pythonVersion}-embed-amd64.zip`);
let bytes=await readFile(archive).catch(()=>null);
if(!bytes||createHash('sha256').update(bytes).digest('hex')!==expected){
 const response=await fetch(`https://www.python.org/ftp/python/${pythonVersion}/python-${pythonVersion}-embed-amd64.zip`,{signal:AbortSignal.timeout(120000)});
 if(!response.ok)throw Error('Unable to download embedded Python');bytes=Buffer.from(await response.arrayBuffer());
 if(createHash('sha256').update(bytes).digest('hex')!==expected)throw Error('Embedded Python SHA-256 mismatch');
 await writeFile(archive,bytes);
}
run('tar.exe',['-xf',archive,'-C',path.join(stage,'runtime')]);
if(tuiOnly)await rm(path.join(stage,'runtime','pythonw.exe'),{force:true});
await stageManagerSource(root,path.join(stage,'bootstrap'),{windowsBootstrap:true});
for(const file of ['LICENSE','THIRD_PARTY_NOTICES.md'])await cp(path.join(root,file),path.join(stage,file));
if(nativeGo){
 const goRoot=execFileSync(go,['env','GOROOT'],{encoding:'utf8',windowsHide:true}).trim();
 const modCache=execFileSync(go,['env','GOMODCACHE'],{encoding:'utf8',windowsHide:true}).trim();
 await cp(path.join(goRoot,'LICENSE'),path.join(stage,'GO-LICENSE'));
 await cp(path.join(modCache,'golang.org/x/sys@v0.49.0/LICENSE'),path.join(stage,'X-SYS-LICENSE'));
}
// The Go module cache marks files read-only; only its notice bytes belong in the
// installer. Keep the copied notice removable during explicit maintenance/QA.
await chmod(path.join(stage,'X-SYS-LICENSE'),0o644);
const version=(await readFile(path.join(root,'apps/manager/VERSION'),'utf8')).trim();
if(tuiOnly){
 await writeFile(path.join(stage,'tui-version.json'),JSON.stringify({version})+'\n');
}else if(!runtimeOnly){
// The new UI is bundled with the installer; the apps/server/maintenance host remains Go.
const desktopPackage=JSON.parse(await readFile(path.join(root,'apps/manager/windows/desktop/package.json'),'utf8'));
if(desktopPackage.version!==version)throw Error('Manager desktop/VERSION mismatch');
run(process.execPath,['node_modules/typescript/bin/tsc','-p','apps/manager/windows/desktop/tsconfig.json']);
run(process.execPath,['node_modules/vite/bin/vite.js','build','--config','apps/manager/windows/desktop/vite.config.mjs']);
const iconEnv={...process.env};delete iconEnv.ELECTRON_RUN_AS_NODE;
execFileSync(createRequire(import.meta.url)('electron'),['apps/manager/windows/scripts/manager-icons.cjs'],{cwd:root,stdio:'inherit',windowsHide:true,env:iconEnv});
run(process.execPath,['node_modules/electron-builder/cli.js','--config','apps/manager/windows/desktop/electron-builder.cjs','--win','dir','--x64','--publish','never']);
await cp(path.join(root,'release/manager-desktop/win-unpacked'),path.join(stage,'desktop'),{recursive:true});
await writeFile(path.join(stage,'desktop-version.json'),JSON.stringify({version})+'\n');
}
if(runtimeOnly){
 console.log('Windows Manager test host/runtime prepared; no installer built.');
 process.exit(0);
}
const {getMakeNsisPath}=createRequire(import.meta.url)('app-builder-lib/out/toolsets/windows.js');
const makensis=process.env.PAWTALK_MAKENSIS?{path:process.env.PAWTALK_MAKENSIS}:await getMakeNsisPath();
const installer=`PawTalk.Server.Manager.${tuiOnly?'TUI.':''}Setup.${version}.exe`;
execFileSync(makensis.path,['/INPUTCHARSET','UTF8',...(tuiOnly?['/DTUI_ONLY']:[]),`/DVERSION=${version}`,`/DSTAGE=${stage}`,`/DOUTPUT=${path.join(output,installer)}`,path.join(root,'apps/manager/windows/service/installer.nsi')],{cwd:root,stdio:'inherit',windowsHide:true,env:{...process.env,...makensis.env}});
console.log('Windows Manager installer built; no publication performed.');
