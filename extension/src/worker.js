import init, {admit_result, appraise_remote, build_info} from './sdk/confido.js';
import {ORIGINS} from './config.js';
let ready;
async function load() {
 const manifest=await (await fetch(new URL('./runtime-manifest.json',import.meta.url))).json();
 if(manifest.pipeline_revision!==3)throw Error('Unsupported result-verifier generation');
 let wasm;
 for(const [path,expected] of Object.entries(manifest.assets)){
  const response=await fetch(new URL(path,import.meta.url));if(!response.ok)throw Error('Missing bundled asset');
  const bytes=await response.arrayBuffer();const hash=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('');
  if(hash!==expected)throw Error('Bundled asset mismatch');if(path.endsWith('.wasm'))wasm=bytes;
 }
 await init({module_or_path:wasm});const info=build_info();
 if(info.core.source_sha256!==manifest.core_source_sha256||info.wrapper.source_sha256!==manifest.wrapper_source_sha256)throw Error('Runtime identity mismatch');
 return info;
}
// The owning extension page checks browser permissions. Dedicated workers
// communicate with that privileged context through a per-attempt private port.
function originPermission(port,origin) {
 if(!port)return Promise.resolve(false);
 return new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{port.close();reject(Error('Origin permission check timed out'));},5000);
  port.onmessage=({data})=>{clearTimeout(timer);port.close();resolve(data===true);};
  port.postMessage(origin);
 });
}
self.onmessage=async({data:{id,operation,input}})=>{
 try{
  await(ready??=load().catch(error=>{ready=undefined;throw error;}));let result;
  if(operation==='metadata')result=build_info();
  else if(operation==='admit')result=admit_result(input.token,input.key,input.expectation);
  else if(operation==='appraise'){
   const url=new URL(input.endpoint);
   if(url.protocol!=='https:' || url.username || url.password || url.hash)throw Error('Explicit HTTPS endpoint required');
   if(ORIGINS.length && !ORIGINS.includes(url.origin))throw Error('Verifier origin is not locally approved');
   if(!await originPermission(input.permissionPort,url.origin))throw Error('Verifier origin permission required');
   const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),30000);
   try{result=await appraise_remote(input.endpoint,input.request,input.key,input.expectation,{signal:controller.signal});}finally{clearTimeout(timer);}
  }else throw Error('Legacy local evidence appraisal retired');
  self.postMessage({id,result});
 }catch(error){input?.permissionPort?.close();self.postMessage({id,error:String(error)});}
};
