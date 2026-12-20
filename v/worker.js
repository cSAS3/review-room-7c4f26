'use strict';
const scope=self.registration.scope;
const shell=new URL('../',scope).href;
self.addEventListener('install',e=>e.waitUntil(self.skipWaiting()));
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
function privateResponse(req) {
 const u=new URL(req.url);
 const [,id,...path]=u.pathname.slice(new URL(scope).pathname.length-1).split('/');
 const name=path.join('/')+(path.at(-1)?'':'index.html');
 const deny=()=>new Response('確認用の入口を開き直してください。',{status:401,headers:{'Content-Type':'text/plain;charset=utf-8','Cache-Control':'no-store'}});
 if(!/^[a-f0-9-]{36}$/.test(id)||!['GET','HEAD'].includes(req.method))return deny();
 return self.clients.matchAll({type:'window',includeUncontrolled:true}).then(clients=>{
   const windows=clients.filter(c=>[shell,shell+'index.html'].includes(c.url.split(/[?#]/)[0]));
   if(!windows.length)return deny();
   return new Promise(resolve=>{
     const t=setTimeout(()=>resolve(deny()),90000);
     for(const c of windows){
       const {port1,port2}=new MessageChannel();
       port1.onmessage=({data})=>{
         clearTimeout(t);
         port1.close();
         resolve(new Response(data.chunk||null,{status:data.status,headers:data.headers||{}}));
       };
       c.postMessage({id,name,range:req.headers.get('range'),head:req.method==='HEAD'},[port2]);
     }
   });
 }).catch(deny);
}
self.addEventListener('fetch',e=>{
 if(e.request.url.startsWith(scope))e.respondWith(privateResponse(e.request));
});
