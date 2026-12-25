import {createServer} from 'vite';
import {spawn} from 'node:child_process';
import {createRequire} from 'node:module';
// Keep the static UI fixture off Vite HMR when its HTTP listener uses an ephemeral port.
const server=await createServer({server:{host:'127.0.0.1',port:0,hmr:false}});await server.listen();
const env={...process.env,PAWTALK_UI_TEST_URL:`http://127.0.0.1:${server.httpServer.address().port}`};delete env.ELECTRON_RUN_AS_NODE;
try{for(const script of process.argv[2]?[process.argv[2]]:['apps/client/windows/tests/video-viewer-ui.cjs','apps/client/windows/tests/peer-audio-ui.cjs','apps/client/windows/tests/voice-compose-ui.cjs','apps/client/windows/tests/chat-compose-ui.cjs','apps/client/windows/tests/server-chat-ui.cjs','apps/client/windows/tests/chat-extras-ui.cjs','apps/client/windows/tests/live-delivery-ui.cjs','apps/client/windows/tests/pending-message-ui.cjs','apps/client/windows/tests/send-stability-ui.cjs','apps/client/windows/tests/history-cache-ui.cjs']){const code=await new Promise((resolve,reject)=>{const child=spawn(createRequire(import.meta.url)('electron'),[script],{env,windowsHide:true,stdio:'inherit'});child.once('error',reject);child.once('exit',resolve);});if(code){process.exitCode=Number(code);break;}}}finally{await server.close();}
