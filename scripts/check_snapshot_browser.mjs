// Actual compiled WASM consumes original Go EAR. Network injection tests only
// the JS transport boundary; this is not a live browser/mTLS deployment test.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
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
const derived=sdk.snapshot_request_from_wire(new Uint8Array(await readFile('wire')),new Uint8Array(await readFile('table')),nonce,expected.material_sha256,expected.model_sha256);
const retained=sdk.prepare_expectation(derived,nonce,expected.material_sha256,expected.model_sha256,expected.not_before,expected.not_after);
stage='real-mtls';
const remote=await sdk.appraise_remote(process.argv[3],derived,key,retained,{fetch:async(url,init)=>new Promise((resolve,reject)=>{
 const req=https.request(url,{method:init.method,headers:init.headers,ca,cert:identity,key:identity,signal:init.signal},response=>{
  let size=0;const chunks=[];response.on('data',chunk=>{size+=chunk.length;if(size>16*1024*1024)req.destroy(Error('response size limit'));else chunks.push(chunk)});
  response.on('error',reject);response.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:response.statusCode})));
 });req.on('error',reject);req.end(init.body);
})});
assert.equal(remote.claims.submods.SEVSNP['ear.status'],'affirming');
console.log('compiled WASM plus real Node mTLS service appraisal passed');

}
main().catch(error=>{
 const message=String(error?.message??'');
 const admission=message.match(/EAR admission failed: ([A-Za-z]+)/)?.[1];
 const code=String(admission??error?.code??error?.name??'unknown').replace(/[^A-Za-z0-9_-]/g,'').slice(0,80);
 console.error(`snapshot-browser-stage=${stage} kind=${code}`);
 process.exitCode=1;
});
