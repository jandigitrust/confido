// Actual compiled WASM consumes original Go EAR. Network injection tests only
// the JS transport boundary; this is not a live browser/mTLS deployment test.
import assert from 'node:assert/strict';
import {readFile,readdir,writeFile} from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
let stage='initialize';
async function main(){
const sdkPath=process.argv[2];
const sdk=await import(pathToFileURL(sdkPath+'/confido.js'));
await sdk.default({module_or_path:await readFile(sdkPath+'/_native_bg.wasm')});
const token=new Uint8Array(await readFile('token'));
const key=new Uint8Array(await readFile('key'));
const request=new Uint8Array(await readFile('request'));
const expected=JSON.parse(await readFile('expectation','utf8'));
stage='original-ear';
for (const name of (await readdir('.')).filter(name=>name.startsWith('weaker-'))){
 const weaker=new Uint8Array(await readFile(name));
 assert.throws(()=>sdk.admit_result(weaker,key,expected));
}
assert.equal(sdk.admit_result(token,key,expected).claims.submods.SEVSNP['ear.status'],'affirming');
stage='mocked-http';
let sent=0;
const admitted=await sdk.appraise_remote('https://verifier.example/v4/appraise',request,key,expected,{fetch:async(url,init)=>{
 sent++;assert.equal(url.pathname,'/v4/appraise');assert.equal(init.method,'POST');assert.equal(init.redirect,'error');assert.deepEqual(init.body,request);return new Response(token);
}});
assert.equal(sent,1);assert.equal(admitted.token,new TextDecoder().decode(token));
assert.throws(()=>sdk.admit_result(token,key,{...expected,material_sha256:'0'.repeat(64)}));
const altered=token.slice();altered[altered.length-10]^=1;assert.throws(()=>sdk.admit_result(altered,key,expected));
await assert.rejects(()=>sdk.appraise_remote('https://verifier.example/v4/appraise',request,key,expected,{fetch:async()=>{throw Error('timeout')}}));
assert.equal(sdk.capabilities.offlineEvidenceAppraisal,false);
console.log('compiled WASM EAR admission and explicit JS service boundary passed');

// Node supplies ordinary mTLS to exercise the real Go HTTP service as well. It
// does not supply an attested workload TLS connection or a browser exporter.
const https=await import('node:https');
const identity=await readFile('identity');
const ca=await readFile('ca');
const nonce=new Uint8Array(await readFile('nonce'));
stage='wire-adapter';
const derived=sdk.snapshot_request_from_wire(expected.context,new Uint8Array(await readFile('wire')),new Uint8Array(await readFile('table')),nonce,expected.material_sha256,expected.model_sha256);
const retained=sdk.prepare_expectation(expected.context,derived,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after);
assert.throws(()=>sdk.prepare_expectation('attested-snapshot/1',derived,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after));
assert.throws(()=>sdk.snapshot_request_from_wire('unknown',new Uint8Array(),new Uint8Array(),nonce,expected.material_sha256,expected.model_sha256));
await assert.rejects(()=>sdk.appraise_remote('https://verifier.example/v4/appraise',request,key,expected,
 {fetch:async()=>new Response(JSON.stringify({kind:'capacity'}),{status:503})}),error=>error instanceof sdk.InvocationError && error.kind==='capacity');
stage='real-mtls';
const transport={fetch:async(url,init)=>new Promise((resolve,reject)=>{
 const req=https.request(url,{method:init.method,headers:init.headers,ca,cert:identity,key:identity,signal:init.signal},response=>{
  let size=0;const chunks=[];response.on('data',chunk=>{size+=chunk.length;if(size>16*1024*1024)req.destroy(Error('response size limit'));else chunks.push(chunk)});
  response.on('error',reject);response.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:response.statusCode})));
 });req.on('error',reject);req.end(init.body);
})};
const endpoint=process.argv[3];
const collected=await sdk.collect_snapshot(expected.context,endpoint.replace('/v4/appraise','/tee-report'),new Uint8Array(await readFile('table')),nonce,expected.material_sha256,expected.model_sha256,transport);
const attempt=sdk.prepare_expectation(expected.context,collected,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after);
const remote=await sdk.appraise_remote(endpoint,collected,key,attempt,transport);
const negative=new Uint8Array(await readFile('negative-request'));
const applicable=sdk.prepare_expectation(expected.context,negative,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after);
assert.equal((await sdk.appraise_remote(process.argv[3],negative,key,applicable,transport)).claims.submods.SEVSNP['ear.status'],'contraindicated');
for(const field of ['profile','request_sha256','model_sha256','material_sha256']){
 assert.throws(()=>sdk.admit_result(token,key,{...expected,[field]:'0'.repeat(64)}));
}
for(const weaker of ['attested-snapshot/1','attested-snapshot/2'].filter(c=>c!==expected.context)){
 assert.throws(()=>sdk.prepare_expectation(weaker,derived,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after));
 assert.throws(()=>sdk.admit_result(token,key,{...expected,context:weaker,profile:sdk.snapshot_profile(weaker)}));
}
assert.throws(()=>sdk.admit_result(token,key,{...expected,not_after:0}));
assert.equal(remote.claims.submods.SEVSNP['ear.status'],'affirming');
await writeFile('wasm-result',JSON.stringify({context:expected.context,request_sha256:attempt.request_sha256,mtls:'affirming',negative:'contraindicated'}));

}
main().catch(error=>{
 const message=String(error?.message??'');
 const admission=message.match(/EAR admission failed: ([A-Za-z]+)/)?.[1];
 const code=String(admission??error?.code??error?.name??'unknown').replace(/[^A-Za-z0-9_-]/g,'').slice(0,80);
 console.error(`snapshot-browser-stage=${stage} kind=${code}`);
 process.exitCode=1;
});
