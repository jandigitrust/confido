const worker=new Worker('worker.js',{type:'module'});
let attempt=0;
const permissionPorts=new Map();
const output=document.querySelector('#result');
worker.onmessage=({data})=>{permissionPorts.get(data.id)?.close();permissionPorts.delete(data.id);if(data.id!==attempt)return;output.textContent=data.error??JSON.stringify(data.result,null,2);};
document.querySelector('#appraise').onsubmit=async event=>{
 event.preventDefault();const id=++attempt;output.textContent='Appraising snapshot';
 try{
  const read=async id=>{const file=document.querySelector('#'+id).files[0];if(!file||file.size>16*1024*1024)throw Error('File missing or exceeds size limit');return new Uint8Array(await file.arrayBuffer());};
  const endpoint=document.querySelector('#endpoint').value;
  const url=new URL(endpoint);
  if(url.protocol!=='https:' || url.username || url.password || url.hash)throw Error('Explicit HTTPS endpoint required');
  if(!await chrome.permissions.request({origins:[url.origin+'/*']}))throw Error('Verifier origin permission denied');
  const expectation=JSON.parse(new TextDecoder().decode(await read('expectation')));
  if(expectation.context!==document.querySelector('#context').value)throw Error('Expectation context differs from selection');
  const request=await read('request'),key=await read('key');
  const channel=new MessageChannel();
  permissionPorts.set(id,channel.port1);
  channel.port1.onmessage=async({data:origin})=>{
   let allowed=false;
   try{allowed=origin===url.origin && id===attempt && await chrome.permissions.contains({origins:[url.origin+'/*']});}catch{}
   channel.port1.postMessage(allowed);
   channel.port1.close();permissionPorts.delete(id);
  };
  worker.postMessage({id,operation:'appraise',input:{endpoint,request,key,expectation,permissionPort:channel.port2}},[channel.port2]);
 }catch(error){permissionPorts.get(id)?.close();permissionPorts.delete(id);if(id===attempt)output.textContent=String(error);}
};
