'use strict';
const el=s=>document.getElementById(s);
const root=new URL('./',location.href);
const bytes=s=>new TextEncoder().encode(s);
let session=null;
let worker;
async function connect(){
 if(!window.isSecureContext||!window.crypto?.subtle||!navigator.serviceWorker)throw Error('unsupported');
 const reg=await navigator.serviceWorker.register('v/worker.js',{scope:'./v/',updateViaCache:'none'});
 const w=reg.installing||reg.waiting||reg.active;
 if(!w)throw Error();
 if(w.state!=='activated')await new Promise((ok,no)=>{
   const t=setTimeout(no,18000);
   w.addEventListener('statechange',()=>{
     if(w.state==='activated'){clearTimeout(t);ok()}
     if(w.state==='redundant'){clearTimeout(t);no()}
   });
 });
 worker=w;
}
async function unpack(key,blob,name) {
 const data=new Uint8Array(blob);
 return crypto.subtle.decrypt({name:'AES-GCM',iv:data.subarray(0,12),additionalData:bytes(name)},key,data.subarray(12));
}
async function cipher(file){
 const r=await fetch(new URL('s/'+file+'.bin?v=20261223e',root),{credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'});
 if(!r.ok)throw Error('fetch');
 return r.arrayBuffer();
}
function lock(){
 session=null;
 el('reader').hidden=true;
 document.querySelector('iframe')?.remove();
 document.querySelector('main').hidden=false;
 el('status').textContent='';
 el('key').value='';
}
el('exit').onclick=()=>{lock();el('key').focus()};
const tabs=['show','flight','atlas'];
function mark(view){
 for(const name of tabs) el(name).setAttribute('aria-pressed',String(name===view));
}
function switchView(view){
 if(!session)return;
 const frame=document.createElement('iframe');
 frame.allowFullscreen=true;
 const hash=view==='show'&&/^#team-[1-9]$/.test(location.hash)?location.hash:'';
 const path={show:'results/index.html',flight:'kingfisher/r41/index.html',atlas:'index.html'}[view];
 frame.title=el(view).textContent;
 frame.src=new URL('v/'+session.id+'/'+path+hash,root).href;
 frame.onload=()=>{
   if(!frame.isConnected||!session)return;
   const path=frame.contentDocument?.location.pathname;
   if(!path)return;
   const tab=path.includes('/kingfisher/r41/')?'flight':path.includes('/results/')?'show':'atlas';
   mark(tab);
   frame.title=el(tab).textContent;
 };
 document.querySelector('iframe')?.remove();
 el('reader').append(frame);
 session.video=null;
 mark(view);
}
for(const name of tabs)el(name).onclick=()=>switchView(name);
window.addEventListener('pagehide',lock);
const loads=new Map();
async function decoded(s,name){
 const file=s.files[name]?.[0];
 if(!file||!/^[a-f0-9]{32}$/.test(file))throw Error();
 const id=s.id+file;
 if(!loads.has(id)){
   const load=cipher(file).then(buf=>unpack(s.key,buf,name)).then(data=>{
     if(s.files[name][1].startsWith('video/')&&s===session)s.video={name,data};
     return data;
   }).finally(()=>loads.delete(id));
   loads.set(id,load);
 }
 return loads.get(id);
}
if('serviceWorker' in navigator)navigator.serviceWorker.addEventListener('message',async e=>{
 const s=session;
 if(!s||e.data?.id!==s.id||e.source?.scriptURL!==new URL('v/worker.js',root).href)return;
 const port=e.ports[0];
 let name=e.data.name;
 if(!port||typeof name!=='string')return;
 try{
   if(Object.hasOwn(s.files,'patch/'+name))name='patch/'+name;
   if(!Object.hasOwn(s.files,name))return port.postMessage({status:404});
   // Some unmodified files are shared with the atlas; use their original paths.
   if(s.files[name][3])name=s.files[name][3];
   const [,type,n]=s.files[name];
   const headers={'Content-Type':type,'Content-Length':String(n),'Cache-Control':'private,no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff'};
   if(e.data.head)return port.postMessage({status:200,headers});
   const data=s.video?.name===name?s.video.data:await decoded(s,name);
   if(session!==s||data.byteLength!==n)throw Error();
   const m=/^bytes=(\d*)-(\d*)$/.exec(e.data.range||'');
   let low=0,high=n-1;
   if(m){
     low=m[1]?Number(m[1]):Math.max(0,n-Number(m[2]));
     high=m[1]&&m[2]?Math.min(n-1,Number(m[2])):n-1;
     if(low>high||low>=n)return port.postMessage({status:416});
     headers['Content-Range']='bytes '+low+'-'+high+'/'+n;
     headers['Content-Length']=String(high-low+1);
   }
   headers['Accept-Ranges']='bytes';
   const chunk=data.slice(low,high+1);
   port.postMessage({status:m?206:200,headers,chunk},[chunk]);
 }catch{port.postMessage({status:503})}
});
el('gate').onsubmit=async event=>{
 event.preventDefault();
 const button=el('gate').querySelector('button');
 if(button.disabled)return;
 button.disabled=true;
 el('status').textContent='確認しています…';
 let secret=el('key').value.trim();
 el('key').value='';
 try{
   await connect();
   const data=new Uint8Array(await cipher('entry'));
   const base=await crypto.subtle.importKey('raw',bytes(secret),'PBKDF2',false,['deriveKey']);
   secret='';
   const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations:600000,salt:data.slice(0,16)},base,{name:'AES-GCM',length:256},false,['decrypt']);
   const clear=await unpack(key,data.slice(16),'entry');
   const files=JSON.parse(new TextDecoder().decode(clear));
   const id=crypto.randomUUID();
   session={files,key,id};
   const hasShow=Object.hasOwn(files,'results/index.html');
   el('show').hidden=el('atlas').hidden=!hasShow;
   el('flight').hidden=!Object.hasOwn(files,'kingfisher/r41/index.html');
   switchView(location.hash==='#flight'&&!el('flight').hidden?'flight':hasShow&&location.hash!=='#atlas'?'show':'atlas');
   document.querySelector('main').hidden=true;
   el('reader').hidden=false;
   el('status').textContent='';
 }catch(e){
   lock();
   el('status').textContent=e?.name==='OperationError'?'開けませんでした。合言葉をもう一度ご確認ください。':'読み込めませんでした。Chrome、Edge または Safari の通常タブでURLを開き直してください。';
 }finally{button.disabled=false}
};
