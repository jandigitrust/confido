const worker=new Worker('worker.js',{type:'module'});
let attempt=0;
const output=document.querySelector('#result');
worker.onmessage=({data})=>{if(data.id!==attempt)return;output.textContent=data.error??JSON.stringify(data.result,null,2);};
document.querySelector('#appraise').onsubmit=async event=>{
 event.preventDefault();const id=++attempt;output.textContent='Appraising snapshot';
 try{
  const read=async id=>{const file=document.querySelector('#'+id).files[0];if(!file||file.size>16*1024*1024)throw Error('File missing or exceeds size limit');return new Uint8Array(await file.arrayBuffer());};
  const endpoint=document.querySelector('#endpoint').value;
  await chrome.permissions.request({origins:[new URL(endpoint).origin+'/*']});
  const expectation=JSON.parse(new TextDecoder().decode(await read('expectation')));
  worker.postMessage({id,operation:'appraise',input:{endpoint,request:await read('request'),key:await read('key'),expectation}});
 }catch(error){output.textContent=String(error);}
};
