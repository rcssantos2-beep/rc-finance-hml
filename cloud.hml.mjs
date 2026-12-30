import * as INBOX from './hml-inbox.mjs';
import {deriveVaultBytes,vaultKeyFromBytes,trustDevice,parseTrust,unlockTrusted,wipe,random,b64,makeGeneration} from './digital-core.mjs';
import {allowedOrigin,supported,enroll,getPrf,diagnostic} from './webauthn.mjs';
const $=id=>document.getElementById(id), V=window.RCFVault, owner='rcf-digital-hml-only', origin=location.origin;
const PREFIX='rcf-unified-hml.v1.', TRUST=PREFIX+'trust', ROW=PREFIX+'cipher-vault', AUTH=PREFIX+'mock-auth';
window.RCFInboxHML=INBOX;
const FAKE_PASS='HML-FICTICIO-16+', TTL=3600_000, IDLE=300_000;
let auth=null,key=null,initial=null,salt=null,started=false,operation=0,busy=false,activity=Date.now(),aborter=null;
const msg=t=>{$('gate-msg').textContent=t};
const get=k=>localStorage.getItem(k),put=(k,v)=>localStorage.setItem(k,JSON.stringify(v)),del=k=>localStorage.removeItem(k);
const parse=k=>JSON.parse(get(k)||'null');
const seed=()=>JSON.parse($('base-data').textContent);
const copy=x=>JSON.parse(JSON.stringify(x));
const sha=async s=>b64(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s))));
const validContext=()=>allowedOrigin(origin)&&window===window.top&&isSecureContext&&!!V;
function currentRow(){let r=parse(ROW);if(r)V.verify(r,r.revision);return r}
function currentMockAuth(){return parse(AUTH)}
function wipeMemory(){if($('hml-inbox-controls'))$('hml-inbox-controls').hidden=true;aborter?.abort();aborter=null;operation++;auth=null;key=null;initial=null;salt=null}
function explicitRevoke(){del(TRUST);del(AUTH)}
function lock(scope='explicit'){if(scope!=='idle')explicitRevoke();wipeMemory();$('app-shell').hidden=true;$('app-shell').inert=true;location.reload();}
function checkActive(n){if(n!==operation)throw Error('Operação cancelada')}
async function authenticateMock(){const n=++operation;explicitRevoke();let accessToken='MOCK_HML_ONLY_'+b64(random(32)),created=Date.now(),expires=created+TTL,generation=makeGeneration();const digest=await sha(accessToken);checkActive(n);const metadata={kind:'MOCK_AAL2_ONLY',owner,generation,digest,created,expires,aal:'aal2'};put(AUTH,metadata);auth={accessToken,...metadata};return auth}
async function verifyMock(token,gen){const a=currentMockAuth(),n=operation;if(!a||a.kind!=='MOCK_AAL2_ONLY'||a.owner!==owner||a.aal!=='aal2'||a.generation!==gen||Date.now()<a.created||Date.now()>=a.expires||typeof token!=='string'||!token.startsWith('MOCK_HML_ONLY_')||await sha(token)!==a.digest)throw Error('Sessão simulada expirada, revogada ou inválida. Faça login completo.');checkActive(n);return {...a,accessToken:token}}
function validTrust(){return parseTrust(get(TRUST),{origin,owner})}
async function openRow(row,k){return {state:await V.open(row,k,owner,row.revision,row.salt),revision:row.revision}}
async function vaultRequest(method,body){
 const n=operation,k=key;if(!auth||!k||!started||!['GET','REFRESH','POST'].includes(method))throw Error('Cofre bloqueado ou operação inválida');
 await verifyMock(auth.accessToken,auth.generation);checkActive(n);
 const row=currentRow();if(!row||row.salt!==salt)throw Error('Identidade do cofre mudou');
 if(method==='GET'||method==='REFRESH'){const x=await openRow(row,k);checkActive(n);return x}
 if(body.revision!==row.revision||auth.expires<=Date.now())throw Error('Revisão divergente; recarregue antes de gravar');
 const envelope=await V.seal(body.state,k,owner,row.revision+1,salt);checkActive(n);
 // Mock database only. With no lock API, refuse mutation to avoid pretending CAS is reliable.
 if(!navigator.locks?.request)throw Error('Gravação simulada indisponível sem suporte a bloqueio entre abas');
 return navigator.locks.request(PREFIX+'write-lock',async()=>{
  checkActive(n);await verifyMock(auth.accessToken,auth.generation);checkActive(n);
  const latest=currentRow();if(latest.revision!==row.revision||latest.salt!==salt)throw Error('Outra sessão modificou os dados; sincronize');
  put(ROW,envelope);const saved=currentRow();if(saved.data!==envelope.data)throw Error('Gravação não confirmada');const x=await openRow(saved,k);checkActive(n);return x;
 });
}
function start(){if(started||!key||!initial||!auth)return;started=true;activity=Date.now();$('gate').hidden=true;$('app-shell').hidden=false;$('app-shell').inert=false;document.body.classList.remove('rc-gated');$('hml-inbox-controls').hidden=false;const s=document.createElement('script');s.src='./app.js';s.onerror=()=>lock('idle');document.body.append(s)}
window.RCFCloud={get mode(){return started?'remote':null},get migrationEnabled(){return false},get encrypted(){return started&&!!key},initial(){if(!initial||!started)throw Error('Cofre bloqueado');const i=initial;initial=null;return copy(i)},request:vaultRequest,lock};
function refreshGate(){try{$('quick').hidden=!supported()||!validTrust();$('quick').disabled=false}catch{$('quick').hidden=true;$('quick').disabled=true;del(TRUST)}$('opt-in').disabled=!supported();if(!$('opt-in').disabled)return;msg('Biometria/PRF não oferecida neste navegador isolado. Login completo continua disponível.')}
function controlsDisabled(b){busy=b;for(const id of ['quick','full-login','unlock-password','opt-in'])$(id).disabled=b;if(!b&&!supported())$('opt-in').disabled=true}
async function enrollTrust(raw,ctx){const n=operation;aborter=new AbortController();let prf;
 try{const {initialPrf,...registration}=await enroll({owner,signal:aborter.signal});prf=initialPrf;checkActive(n);if(!prf)prf=await getPrf({...registration,signal:aborter.signal});checkActive(n);await verifyMock(auth.accessToken,auth.generation);checkActive(n);
  const trust=await trustDevice({...ctx,...registration,prf,rawKey:raw,accessToken:auth.accessToken,generation:auth.generation,authExpires:auth.expires});checkActive(n);put(TRUST,trust);return true
 }catch(e){del(TRUST);if(n===operation)alert('A digital não foi ativada. '+diagnostic(e)+'. O cofre continua protegido pela senha de teste. Se houver erro, envie somente o código HML-D.');return false}finally{wipe(prf);aborter=null}
}
async function passwordUnlock(){
 if(busy)return;controlsDisabled(true);let p=$('hml-pass').value,raw;const n=operation;
 try{
  if(p!==FAKE_PASS)throw Error('Use exclusivamente a frase fictícia indicada no teste.');
  if(!auth)throw Error('Simule o login com TOTP primeiro');
  await verifyMock(auth.accessToken,auth.generation);checkActive(n);
  let row=currentRow();salt=row?.salt||V.newSalt();raw=await deriveVaultBytes(p,salt);checkActive(n);key=await vaultKeyFromBytes(raw);checkActive(n);
  if(!row){if(!navigator.locks?.request)throw Error('O navegador não permite inicialização segura do laboratório');row=await V.seal(seed(),key,owner,1,salt);checkActive(n);await navigator.locks.request(PREFIX+'write-lock',()=>{checkActive(n);if(currentRow())throw Error('Cofre criado em outra aba');put(ROW,row)});}
  initial=await openRow(row,key);checkActive(n);
  if($('opt-in').checked&&supported())await enrollTrust(raw,{origin,owner,vaultSalt:salt});
  checkActive(n);start()
 }catch(e){if(n===operation){key=null;salt=null;initial=null;msg(e.message);}}finally{wipe(raw);p='';$('hml-pass').value='';controlsDisabled(false)}
}
async function quickUnlock(){
 if(busy)return;controlsDisabled(true);const n=operation;aborter=new AbortController();let prf;
 try{const trust=validTrust();prf=await getPrf({credentialId:trust.credentialId,prfSalt:trust.prfSalt,signal:aborter.signal});checkActive(n);
  const unlocked=await unlockTrusted(trust,{origin,owner,credentialId:trust.credentialId,prf});checkActive(n);auth=await verifyMock(unlocked.accessToken,trust.generation);checkActive(n);
  const row=currentRow();if(!row||row.salt!==trust.vaultSalt)throw Error('Cofre diferente; repita login e senha');key=unlocked.key;salt=trust.vaultSalt;initial=await openRow(row,key);checkActive(n);start();
 }catch(e){if(n===operation){auth=null;key=null;salt=null;initial=null;msg('Não foi possível desbloquear: '+diagnostic(e)+'. Repita login completo.');}}finally{wipe(prf);aborter=null;controlsDisabled(false)}
}
async function login(){if(busy)return;controlsDisabled(true);try{await authenticateMock();$('quick').hidden=true;$('full-login').hidden=true;$('password-step').hidden=false;activity=Date.now();msg('Sessão AAL2 apenas simulada. Nenhum serviço externo.');$('hml-pass').focus()}catch(e){msg(e.message)}finally{controlsDisabled(false)}}
if(!validContext()){for(const id of ['quick','full-login','unlock-password','opt-in','forget'])$(id).disabled=true;msg('Origem não autorizada para este laboratório. Utilize localhost ou preview isolado do projeto HML.');}
else{
 refreshGate();$('quick').addEventListener('click',quickUnlock);$('full-login').addEventListener('click',login);$('unlock-password').addEventListener('click',passwordUnlock);$('forget').addEventListener('click',()=>lock('explicit'));
 $('hml-pass').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();passwordUnlock()}});
 for(const ev of ['pointerdown','keydown','touchstart','scroll'])window.addEventListener(ev,()=>{activity=Date.now()},{passive:true});
 const idle=()=>{if(auth&&(Date.now()-activity>=IDLE||Date.now()>=auth.expires||Date.now()<auth.created))lock('idle')};
 setInterval(idle,1000);document.addEventListener('visibilitychange',idle);
 // Revoking or rotating mock authorization in another tab locks this tab too.
 window.addEventListener('storage',e=>{if(e.key===AUTH&&auth&&currentMockAuth()?.generation!==auth.generation)lock('idle')});
 window.addEventListener('pagehide',()=>{wipeMemory();$('app-shell').hidden=true;$('app-shell').inert=true});window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
}
