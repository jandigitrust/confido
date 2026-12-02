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
self.onmessage=async({data:{id,operation,input}})=>{
 try{
  await(ready??=load());let result;
  if(operation==='metadata')result=build_info();
  else if(operation==='admit')result=admit_result(input.token,input.key,input.expectation);
  else if(operation==='appraise'){
   if(!ORIGINS.includes(new URL(input.endpoint).origin))throw Error('Verifier origin is not locally approved');
   const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),30000);
   try{result=await appraise_remote(input.endpoint,input.request,input.key,input.expectation,{signal:controller.signal});}finally{clearTimeout(timer);}
  }else throw Error('Legacy local evidence appraisal retired');
  self.postMessage({id,result});
 }catch(error){self.postMessage({id,error:String(error)});}
};
