// Exercise worker recovery and browser-granted origins, plus stale UI events.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
import {MessageChannel} from 'node:worker_threads';

const info={core:{source_sha256:'core'},wrapper:{source_sha256:'wrapper'}};
const manifest={pipeline_revision:3,assets:{},core_source_sha256:'core',wrapper_source_sha256:'wrapper'};
let transient=true,sent=0;
const messages=[];
const self={postMessage:message=>messages.push(message)};
const ORIGINS=[];
const worker=vm.createContext({self,ORIGINS,URL,crypto:webcrypto,AbortController,setTimeout,clearTimeout,
 init:async()=>{},build_info:()=>info,admit_result:()=>({}),
 appraise_remote:async()=>{sent++;return {};},
 fetch:async()=>{if(transient){transient=false;throw Error('temporary asset fetch failure');}return {json:async()=>manifest};}});
const source=(await readFile(new URL('../../extension/src/worker.js',import.meta.url),'utf8'))
 .replace(/^import .*;\n/gm,'').replaceAll('import.meta.url',JSON.stringify('https://extension.invalid/worker.js'));
vm.runInContext(source,worker);
await self.onmessage({data:{id:1,operation:'metadata'}});
assert.ok(messages.at(-1).error);
await self.onmessage({data:{id:2,operation:'metadata'}});
assert.ok(messages.at(-1).result);
const input={endpoint:'https://verifier.example/v4/appraise'};
await self.onmessage({data:{id:3,operation:'appraise',input}});
assert.ok(messages.at(-1).error);assert.equal(sent,0);
const channel=new MessageChannel();
channel.port1.onmessage=({data})=>{channel.port1.postMessage(data==='https://verifier.example');channel.port1.close();};
await self.onmessage({data:{id:4,operation:'appraise',input:{...input,permissionPort:channel.port2}}});
assert.ok(messages.at(-1).result);assert.equal(sent,1);
ORIGINS.push('https://other-verifier.example');
await self.onmessage({data:{id:5,operation:'appraise',input}});
assert.ok(messages.at(-1).error);assert.equal(sent,1);

const output={textContent:''},form={};
const endpoint={value:input.endpoint};
const fileBytes=new TextEncoder().encode('{"context":"attested-snapshot/2"}');
const file={size:fileBytes.length,arrayBuffer:async()=>fileBytes.buffer};
let completeOldPermission,permissionCalls=0;
let browserWorker;
class Worker {
 constructor(){browserWorker=this;}
 postMessage(message){this.onmessage({data:{id:message.id,result:{current:true}}});}
}
const ui=vm.createContext({Worker,URL,TextDecoder,Uint8Array,MessageChannel,
 document:{querySelector:selector=>selector==='#result'?output:selector==='#appraise'?form:selector==='#endpoint'?endpoint:selector==='#context'?{value:'attested-snapshot/2'}:{files:[file]}},
 chrome:{permissions:{contains:async()=>true,request:()=>++permissionCalls===1?new Promise(resolve=>{completeOldPermission=resolve;}):Promise.resolve(true)}}});
vm.runInContext(await readFile(new URL('../../extension/src/ui.js',import.meta.url),'utf8'),ui);
const old=form.onsubmit({preventDefault(){}});
await form.onsubmit({preventDefault(){}});
const current=output.textContent;
assert.match(current,/current/);
completeOldPermission(false);await old;
assert.equal(output.textContent,current);
console.log('Extension worker recovery, origin permission and stale UI checks passed');
