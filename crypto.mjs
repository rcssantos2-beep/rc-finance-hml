// No credentials here. WebCrypto-only, shared Worker/browser protocol.
const te=new TextEncoder(), td=new TextDecoder('utf-8',{fatal:true});
const bytes=x=>te.encode(x);
export const b64u=b=>{const v=new Uint8Array(b);if(typeof v.toBase64==='function')return v.toBase64({alphabet:'base64url',omitPadding:true});let out='';for(let i=0;i<v.length;i+=0x8000)out+=String.fromCharCode(...v.subarray(i,i+0x8000));return btoa(out).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
export function unb64(s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]+$/.test(s))throw Error('INVALID_ENCODING');return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0))}
export const canon=x=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
const digest=async x=>new Uint8Array(await crypto.subtle.digest('SHA-256',bytes(x)));
export async function publicKeyId(jwk){if(jwk.kty!=='EC'||jwk.crv!=='P-256'||typeof jwk.x!=='string'||typeof jwk.y!=='string'||jwk.d)throw Error('INVALID_PUBLIC_KEY');return b64u(await digest(canon({kty:'EC',crv:'P-256',x:jwk.x,y:jwk.y})))}
export async function keypair(){const p=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);return{privateJwk:await crypto.subtle.exportKey('jwk',p.privateKey),publicJwk:await crypto.subtle.exportKey('jwk',p.publicKey)}}
export async function signpair(){const p=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);return{privateJwk:await crypto.subtle.exportKey('jwk',p.privateKey),publicJwk:await crypto.subtle.exportKey('jwk',p.publicKey)}}
async function aes(privateKey,peerPublic,salt,metadata){
 const peer=await crypto.subtle.importKey('jwk',peerPublic,{name:'ECDH',namedCurve:'P-256'},false,[]);
 const shared=await crypto.subtle.deriveBits({name:'ECDH',public:peer},privateKey,256);
 let hk;try{hk=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);}finally{new Uint8Array(shared).fill(0)}
 return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:bytes('rcf:sealed-inbox:v1:'+canon(metadata))},hk,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
const meta=e=>({version:e.version,owner:e.owner,id:e.id,recipientKid:e.recipientKid,senderKid:e.senderKid,dedupe:e.dedupe,createdAt:e.createdAt});
async function signatureValue(e){return bytes('rcf:sealed-inbox-sign:v1:'+canon(e))}
export async function seal({owner,id,dedupe,payload,recipient,signerPrivate,signerPublic,now=new Date()}){
 const recipientKid=await publicKeyId(recipient), senderKid=await publicKeyId(signerPublic);
 const eph=await keypair(), ep=await crypto.subtle.importKey('jwk',eph.privateJwk,{name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
 const salt=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12));
 let e={version:1,owner,id,recipientKid,senderKid,dedupe,createdAt:now.toISOString(),ephemeral:eph.publicJwk,salt:b64u(salt),iv:b64u(iv)};
 const a=await aes(ep,recipient,salt,meta(e));
 e.ciphertext=b64u(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:bytes(canon(meta(e))),tagLength:128},a,bytes(canon(payload))));
 const key=await crypto.subtle.importKey('jwk',signerPrivate,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 return {...e,signature:b64u(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,await signatureValue(e)))};
}
export async function unseal(e,{owner,recipientPrivate,recipientPublic,signerPublic}){
 if(e.version!==1||e.owner!==owner||e.recipientKid!==await publicKeyId(recipientPublic)||e.senderKid!==await publicKeyId(signerPublic)||typeof e.id!=='string'||typeof e.dedupe!=='string')throw Error('ENVELOPE_BINDING');
 const {signature,...signed}=e, verify=await crypto.subtle.importKey('jwk',signerPublic,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},verify,unb64(signature),await signatureValue(signed)))throw Error('ENVELOPE_SIGNATURE');
 const salt=unb64(e.salt),iv=unb64(e.iv);if(salt.length!==32||iv.length!==12)throw Error('ENVELOPE_PARAMETERS');
 const privateKey=await crypto.subtle.importKey('jwk',recipientPrivate,{name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);
 const a=await aes(privateKey,e.ephemeral,salt,meta(e));
 return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:bytes(canon(meta(e))),tagLength:128},a,unb64(e.ciphertext))));
}
export async function hmac(secret,message){const k=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return new Uint8Array(await crypto.subtle.sign('HMAC',k,bytes(message)))}
export async function verifyWebhook(header,raw,secret,unix=Math.floor(Date.now()/1000)){
 if(!secret||!/^t=\d{1,12},v1=[a-f0-9]{64}$/.test(header??''))return false;
 const [,ts,mac]=header.match(/^t=(\d+),v1=([a-f0-9]+)$/);if(Math.abs(unix-Number(ts))>300)return false;
 const k=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
 return crypto.subtle.verify('HMAC',k,Uint8Array.from(mac.match(/../g),b=>parseInt(b,16)),bytes(ts+'.'+raw));
}
