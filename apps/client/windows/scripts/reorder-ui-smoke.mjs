import {createServer} from 'vite';
import {spawn} from 'node:child_process';
import {createRequire} from 'node:module';
// Static Electron smoke needs no HMR; an ephemeral Vite port otherwise advertises WebSocket port 0.
const server=await createServer({server:{host:'127.0.0.1',port:0,hmr:false}});await server.listen();
const env={...process.env,PAWTALK_UI_TEST_URL:`http://127.0.0.1:${server.httpServer.address().port}`};delete env.ELECTRON_RUN_AS_NODE;
try{const code=await new Promise((resolve,reject)=>{const child=spawn(createRequire(import.meta.url)('electron'),[process.argv[2]||'apps/client/windows/tests/reorder-ui.cjs'],{env,windowsHide:true,stdio:'inherit'});child.once('error',reject);child.once('exit',resolve);});if(code)process.exitCode=Number(code);}finally{await server.close();}
