import {random,b64,decode,wipe} from './digital-core.mjs';
// Only this explicitly isolated preview. Never run on production origin.
export function allowedOrigin(origin){try{const u=new URL(origin);return (u.origin===origin&&u.protocol==='http:'&&u.hostname==='localhost')||(u.origin===origin&&u.protocol==='https:'&&u.hostname==='rcssantos2-beep.github.io'&&['/rc-finance-hml/','/rc-finance-hml/index.html'].includes(globalThis.location?.pathname))}catch{return false}}
const MESSAGES={
 'HML-D01':'Contexto seguro ou API WebAuthn indisponível',
 'HML-D02':'Cadastro de chave interrompido ou recusado pelo Android',
 'HML-D03':'Contexto da credencial inválido',
 'HML-D04':'Verificação do dispositivo não comprovada',
 'HML-D05':'Chave retornada pelo Android inválida',
 'HML-D06':'Confirmação da chave interrompida ou recusada pelo Android',
 'HML-D07':'A chave escolhida não entregou a extensão PRF de criptografia',
 'HML-D08':'Proteção local do cofre não concluída'
};
function deny(code){const e=new Error(MESSAGES[code]||MESSAGES['HML-D08']);e.hmlCode=code;throw e}
export function diagnostic(e){const code=Object.hasOwn(MESSAGES,e?.hmlCode)?e.hmlCode:'HML-D08';return code+' — '+MESSAGES[code]}
function context(){const origin=globalThis.location?.origin;if(!allowedOrigin(origin)||!globalThis.isSecureContext||globalThis.window!==window.top||!globalThis.PublicKeyCredential||!navigator.credentials||!crypto.subtle)deny('HML-D01');return {origin,rp:new URL(origin).hostname}}
export function supported(){try{context();return true}catch{return false}}
function verifyClient(r,challenge,type,origin){let c;try{c=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(r.clientDataJSON))}catch{deny('HML-D03')}if(c.type!==type||c.challenge!==b64(challenge)||c.origin!==origin||c.crossOrigin===true||c.topOrigin&&c.topOrigin!==origin)deny('HML-D03')}
async function verifyAuth(buffer,rp){const a=new Uint8Array(buffer||new ArrayBuffer(0));if(a.length<37||!(a[32]&1)||!(a[32]&4)||b64(a.slice(0,32))!==b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(rp))))deny('HML-D04')}
function extensionBuffers(c){const e=c?.getClientExtensionResults?.()?.prf;return [e?.results?.first,e?.results?.second].map(v=>v instanceof ArrayBuffer?new Uint8Array(v):null)}
export async function enroll({owner,signal}){
 const {origin,rp}=context(),challenge=random(32),prfSalt=b64(random(32));
 const ownerBytes=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(owner)));
 let c;
 try{c=await navigator.credentials.create({signal,publicKey:{rp:{id:rp,name:'RC Finance | Homologação'},user:{id:ownerBytes,name:'ficticio-digital',displayName:'HML — usuário fictício'},challenge,pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',requireResidentKey:true,userVerification:'required'},attestation:'none',timeout:60000,extensions:{prf:{eval:{first:decode(prfSalt,32)}}}}})}catch{deny('HML-D02')}
 let raw,second;
 try{
  [raw,second]=extensionBuffers(c);
  if(!c||c.type!=='public-key')deny('HML-D05');
  verifyClient(c.response,challenge,'webauthn.create',origin);
  if(typeof c.response.getAuthenticatorData!=='function')deny('HML-D04');
  await verifyAuth(c.response.getAuthenticatorData(),rp);
  let credentialId;try{credentialId=b64(c.rawId);decode(credentialId,1,1024)}catch{deny('HML-D05')}
  // Registration may deliver the PRF directly. If it does not, a verified assertion must deliver it.
  if(raw&&raw.length!==32)deny('HML-D07');
  return {credentialId,prfSalt,initialPrf:raw?.slice()||null};
 }finally{wipe(raw);wipe(second)}
}
export async function getPrf({credentialId,prfSalt,signal}){
 const {origin,rp}=context(),challenge=random(32);const id=decode(credentialId,1,1024),salt=decode(prfSalt,32);
 let c;try{c=await navigator.credentials.get({signal,publicKey:{rpId:rp,challenge,allowCredentials:[{type:'public-key',id}],userVerification:'required',timeout:60000,extensions:{prf:{eval:{first:salt}}}}})}catch{deny('HML-D06')}
 let raw,second;try{
  [raw,second]=extensionBuffers(c);
  if(!c||c.type!=='public-key'||b64(c.rawId)!==credentialId)deny('HML-D05');
  verifyClient(c.response,challenge,'webauthn.get',origin);
  await verifyAuth(c.response.authenticatorData,rp);
  if(!raw||raw.length!==32)deny('HML-D07');
  return raw.slice();
 }finally{wipe(raw);wipe(second)}
}
