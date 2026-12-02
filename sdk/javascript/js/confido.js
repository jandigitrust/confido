/** v0.3 browser SDK. The configured verifier service appraises evidence.
 * WASM authenticates its ORIGINAL EAR and local expectation. Browser TLS cannot
 * supply attested peer ownership or a TLS exporter to this module.
 */
import initialize, {snapshot_profile, admit_result as admit, build_info as info, snapshot_request_from_wire as wireRequest, prepare_expectation as prepare} from './_native.js';
export default initialize;
export {snapshot_profile};
export const capabilities = Object.freeze({offlineEvidenceAppraisal: false, remoteAppraisal: true, resultAdmission: true, attestedPeerAuthentication: false});
export const build_info = () => JSON.parse(info());
export function admit_result(token, verifierKey, expectation, observedAt = Math.floor(Date.now()/1000)) {
  if (!(token instanceof Uint8Array) || token.byteLength > 16*1024*1024) throw Error('EAR size/type limit');
  return JSON.parse(admit(token, verifierKey, JSON.stringify(expectation),observedAt));
}
const errorKinds = new Set(["invalid_input", "invalid_context", "invalid_policy", "invalid_configuration", "invalid_material", "unsupported_profile", "unsupported_version", "unsupported_provider", "not_initialized", "closed", "capacity", "deadline", "cancelled", "resource_limit", "unauthorized", "transport", "internal"]);
export class InvocationError extends Error {
  constructor(kind) { super('appraisal invocation failed: '+kind); this.kind=kind; }
}
function httpsEndpoint(endpoint) {
  let url;
  try { url=new URL(endpoint); } catch { throw new InvocationError('invalid_input'); }
  if (url.protocol!=='https:' || url.username || url.password || url.hash) throw new InvocationError('invalid_input');
  return url;
}
async function post(send,url,options,budgetMs) {
  if (!Number.isInteger(budgetMs) || budgetMs<1 || budgetMs>120000) throw new InvocationError("invalid_input");
  const deadline=AbortSignal.timeout(budgetMs);
  const signal=options.signal ? AbortSignal.any([deadline,options.signal]) : deadline;
  try {
    const response=await send(url,{...options,redirect:'error',signal});
    const body=await readBounded(response,response.ok ? 16*1024*1024 : 4096);
    if (!response.ok) {
      let kind='transport';
      try {const parsed=JSON.parse(new TextDecoder().decode(body));if(errorKinds.has(parsed.kind))kind=parsed.kind;} catch {}
      throw new InvocationError(kind);
    }
    return body;
  } catch (e) {
    if(e instanceof InvocationError)throw e;
    throw new InvocationError(deadline.aborted?'deadline':signal.aborted?'cancelled':'transport');
  }
}
export async function appraise_remote(endpoint, request, verifierKey, expectation, {fetch: send = fetch, signal, budgetMs=30000} = {}) {
  if (!(request instanceof Uint8Array)) throw new InvocationError('invalid_input');
  if (request.byteLength > 16*1024*1024) throw new InvocationError('resource_limit');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',request));
  if (Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('') !== expectation.request_sha256) throw new InvocationError('invalid_context');
  const url = httpsEndpoint(endpoint);
  const response = await post(send,url, {method:'POST', headers:{'Content-Type':'application/json'}, body:request, redirect:'error', signal},budgetMs);
  return admit_result(response,verifierKey,expectation);
}

async function readBounded(response,limit) {
  const reader = response.body.getReader(); let size=0; const chunks=[];
  try { while (true) {const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>limit)throw new InvocationError('resource_limit');chunks.push(value);} }
  finally {await reader.cancel();reader.releaseLock();}
  const token=new Uint8Array(size);let offset=0;for(const chunk of chunks){token.set(chunk,offset);offset+=chunk.length;}
  return token;
}

function bounded(bytes, name) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > 16*1024*1024) throw Error(name+' size/type limit');
}
export function snapshot_request_from_wire(context,response, table, nonce, material, model) {
  bounded(response,'Response'); bounded(table,'Certificate table'); bounded(nonce,'Nonce');
  if (nonce.length!==32 || material.length!==64 || model.length!==64) throw Error('Invalid independent context');
  return wireRequest(context,response,table,nonce,material,model);
}

export function prepare_expectation(context,request,nonce,material,model,from,to) {
  bounded(request,'Request');bounded(nonce,'Nonce');
  if (nonce.length!==32 || material.length!==64 || model.length!==64) throw Error('Invalid independent context');
  return JSON.parse(prepare(context,request,nonce,material,model,from,to));
}

export async function collect_snapshot(context, endpoint, table, nonce, material, model, {fetch: send = fetch, signal, budgetMs=30000} = {}) {
  snapshot_profile(context);
  const url = httpsEndpoint(endpoint);
  bounded(nonce,'Nonce');
  if (nonce.length !== 32) throw Error('Invalid challenge');
  const response = await post(send,url,{method:'POST',headers:{'Content-Type':'application/json'},redirect:'error',signal,
    body:JSON.stringify({nonce:btoa(String.fromCharCode(...nonce))})},budgetMs);
  return snapshot_request_from_wire(context,response,table,nonce,material,model);
}
