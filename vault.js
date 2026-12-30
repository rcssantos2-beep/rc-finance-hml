'use strict';
// Keys exist only in the current unlocked browser context. All financial fields are encrypted.
window.RCFVault=(()=>{
 const te=new TextEncoder(),td=new TextDecoder('utf-8',{fatal:true}),ITER=600000,MAX=8*1024*1024;
 const b64=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)};
 const unb64=(s,n)=>{if(typeof s!=='string'||s.length>MAX||s.length%4!==0||/[^A-Za-z0-9+/=]/.test(s)||/=.+[^=]/.test(s)||/={3,}/.test(s))throw Error('Cofre inválido.');let b=Uint8Array.from(atob(s),c=>c.charCodeAt(0));if(n!==undefined&&b.length!==n)throw Error('Cofre inválido.');return b;};
 const random=n=>crypto.getRandomValues(new Uint8Array(n));
 const aad=(uid,rev,salt)=>te.encode('RCF-VAULT-V1|'+uid+'|'+rev+'|'+salt);
 function verify(e,rev){if(!e||Object.keys(e).sort().join(',')!=='data,format,iv,revision,salt,version'||e.format!=='RCF-VAULT'||e.version!==1||!Number.isSafeInteger(rev)||rev<1||e.revision!==rev)throw Error('Formato ou revisão do cofre inválidos.');unb64(e.salt,16);unb64(e.iv,12);return e;}
 async function derive(pass,salt){if(typeof pass!=='string'||pass.length<16||pass.length>1024)throw Error('Use uma frase-senha de 16 caracteres ou mais.');const p=await crypto.subtle.importKey('raw',te.encode(pass),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt:unb64(salt,16),iterations:ITER,hash:'SHA-256'},p,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
 async function seal(state,key,uid,revision,salt){if(!Number.isSafeInteger(revision)||revision<1)throw Error('Revisão inválida.');const iv=random(12),plain=te.encode(JSON.stringify(state));if(plain.length>5.8*1024*1024)throw Error('Base acima do limite do cofre. Exporte backup protegido.');const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(uid,revision,salt),tagLength:128},key,plain);return {format:'RCF-VAULT',version:1,revision,salt,iv:b64(iv),data:b64(new Uint8Array(ct))};}
 async function open(e,key,uid,rev,salt){verify(e,rev);if(e.salt!==salt)throw Error('Identidade do cofre mudou. Reabra a sessão.');try{const p=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(e.iv,12),additionalData:aad(uid,rev,salt),tagLength:128},key,unb64(e.data));return JSON.parse(td.decode(p));}catch{throw Error('Frase-senha incorreta ou cofre alterado. Nenhuma gravação realizada.');}}
 return Object.freeze({derive,seal,open,verify,newSalt:()=>b64(random(16))});
})();
