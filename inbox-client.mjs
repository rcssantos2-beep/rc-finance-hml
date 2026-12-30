import {unseal,canon} from './crypto.mjs';
const desc=s=>String(s??'').normalize('NFKD').replace(/\p{Diacritic}/gu,'').toLowerCase().replace(/[^a-z0-9]+/g,' ').trim();
const days=(a,b)=>Math.abs(Date.parse(a)-Date.parse(b))/86400000;
const payment=/credit card payment|pagamento (de )?(cartao|fatura)|fatura paga/;
const transfer=/transfer|pix/;
export function movement(row){
 const label=desc(row.category+' '+row.description);
 if(['PAGAMENTO_FATURA','PAGAMENTO'].includes(row.operationType)&&row.accountType==='CREDIT'||payment.test(label))return {class:'card_payment',budget:false,cash:row.accountType==='BANK',review:true};
 if(['TED','DOC','PIX','TRANSFERENCIA_MESMA_INSTITUICAO'].includes(row.operationType)||transfer.test(label))return {class:'transfer_review',budget:false,cash:row.accountType==='BANK',review:true}; // own-vs-third-party unresolved
 if(row.accountType==='CREDIT'&&row.type==='DEBIT'&&row.cents>0)return {class:'card_purchase',budget:true,cash:false,review:true};
 if(row.accountType==='CREDIT'&&row.operationType==='ESTORNO')return {class:'card_refund',budget:false,cash:false,review:true};
 if(row.accountType==='CREDIT')return {class:'card_credit_review',budget:false,cash:false,review:true};
 return {class:'bank_activity',budget:false,cash:row.status==='POSTED',review:true};
}
export function propose(payload,known=[]){
 if(!payload||payload.account&&payload.account.id!==payload.accountId||payload.source!=='pluggy-v2'||!Array.isArray(payload.rows)||!Array.isArray(payload.missing)||!['snapshot','changes'].includes(payload.kind))throw Error('INVALID_PAYLOAD');
 const ids=new Set(),same=new Map(known.filter(x=>x.id&&x.accountId).map(x=>[x.accountId+'|'+x.id,x]));
 return {accountSnapshot:payload.account??null,proposals:payload.rows.map(r=>{
  if(r.accountId!==payload.accountId||!r.id||ids.has(r.id))throw Error('PAYLOAD_SCOPE');ids.add(r.id);
  const old=same.get(r.accountId+'|'+r.id);const candidate=old?[]:known.filter(k=>((r.providerId&&k.providerId===r.providerId)||(k.accountId===r.accountId&&k.cents===r.cents&&days(k.date,r.date)<=3&&desc(k.description)===desc(r.description))));
  const sameValue=old&&Object.keys(r).every(k=>canon(r[k])===canon(old[k]));
  const stale=old&&Number.isFinite(Date.parse(old.updatedAt))&&Number.isFinite(Date.parse(r.updatedAt))&&Date.parse(r.updatedAt)<Date.parse(old.updatedAt);
  const operation=sameValue?'unchanged':stale?'stale_ignore':old?'review_update':candidate.length?'possible_duplicate':'review_new';
  return {row:r,operation,candidateCount:candidate.length,...movement(r),review:!['unchanged','stale_ignore'].includes(operation)}
 }),missing:payload.missing.map(id=>({id,accountId:payload.accountId,operation:'review_missing_never_delete'})),emptySnapshot:payload.kind==='snapshot'&&payload.rows.length===0};
}
/**
 * Only user-approved deterministic preview through an unlocked AAL2 session.
 * loadCommitted() returns receipts from the encrypted, durable vault.
 * commitReviewed() MUST atomically persist reviewed rows and receipt in same cofre save, then return verified revision.
 * Never pass real data into this laboratory. The original PWA adapter remains a separate gate.
 */
export async function handleEnvelope(row,{keys,loadCommitted,review,commitReviewed,ack,now=()=>new Date()}){
 if(row.acked_at||!row.envelope)return {state:'already_acknowledged'};
 const e=row.envelope;if(e.id!==row.id||e.owner!==row.user_id||e.dedupe!==row.dedupe_key)throw Error('ROW_BINDING');
 const payload=await unseal(e,keys);
 if(payload.asOf!==e.createdAt)throw Error('TIMESTAMP_BINDING');
 let committed=await loadCommitted();const already=committed.receipts?.find(x=>x.id===e.id&&x.dedupe===e.dedupe);
 if(!already){
  const staged=propose(payload,committed.known??[]);
  const approved=await review(staged);if(!approved)return {state:'awaiting_review'};
  const receipt={id:e.id,dedupe:e.dedupe,at:now().toISOString()};
  const revision=await commitReviewed({approved,receipt,expectedRevision:committed.revision});
  if(revision===undefined||revision===null||revision===false)throw Error('COMMIT_UNCONFIRMED');
  committed=await loadCommitted();if(!committed.receipts?.some(x=>x.id===e.id&&x.dedupe===e.dedupe))throw Error('RECEIPT_NOT_DURABLE');
 }
 await ack({id:e.id,dedupe:e.dedupe,envelope:null,acked_at:now().toISOString()});return {state:'acknowledged'};
}
