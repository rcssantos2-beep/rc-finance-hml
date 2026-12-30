import { keypair, signpair, seal, unseal, canon, b64u } from './crypto.mjs';
import { propose, handleEnvelope } from './inbox-client.mjs';
const OWNER='rcf-digital-hml-only', ACTION='Inbox HML — revisão confirmada', ACCOUNTS={BANK:'HML-CONTROLLED-BANK',CREDIT:'HML-CARD-NUBANK'};
const TE=new TextEncoder();
const hash=async(s)=>b64u(await crypto.subtle.digest('SHA-256',TE.encode(s)));
const clone=x=>JSON.parse(JSON.stringify(x));
const dateOK=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(s)&&!isNaN(Date.parse(s+'T00:00:00Z'))&&new Date(s+'T00:00:00Z').toISOString().slice(0,10)===s;
const base={date:'2026-12-23',dateSP:'2026-12-23',dateRaw:'2026-12-23T15:00:00Z',purchaseDate:null,createdAt:'2026-12-23T15:00:00Z',updatedAt:'2026-12-23T15:00:00Z',status:'POSTED',type:'DEBIT',currency:'BRL',providerId:null,operationType:'DEBIT_CARD',category:'Despesa fictícia',billId:null,cardFinal:null,installment:null,totalInstallments:null};
function example(kind){
 const card={...base,id:'HML-TX-CARD-01',accountId:ACCOUNTS.CREDIT,accountType:'CREDIT',operationType:'PURCHASE',cents:2750,description:'LAB: compra à vista fictícia'};
 const debit={...base,id:'HML-TX-BANK-01',accountId:ACCOUNTS.BANK,accountType:'BANK',cents:-1250,description:'LAB: débito fictício'};
 if(kind==='card')return [card];
 if(kind==='pending')return [{...card,id:'HML-TX-PENDING-01',status:'PENDING'}];
 if(kind==='mixed')return [debit,{...debit,id:'HML-TX-TRANSFER-01',cents:-4250,operationType:'PIX',description:'LAB: transferência fictícia'}];
 if(kind==='debit')return [debit];
 throw Error('Amostra não autorizada');
}
export const receiptAction=ACTION;
export function readReceipts(state){
 const entries=state.history.filter(x=>x.action===ACTION).map(x=>{
  const m=JSON.parse(x.detail);
  if(!m?.receipt||typeof m.receipt.id!=='string'||typeof m.receipt.dedupe!=='string'||!Array.isArray(m.known))throw Error('Recibo de homologação inválido');
  return m;
 });
 return {receipts:entries.map(x=>x.receipt),known:entries.flatMap(x=>x.known)};
}
export async function candidate(staged,category){
 if(staged.missing.length||staged.emptySnapshot||staged.proposals.length!==1)throw Error('Lote múltiplo, vazio ou com remoção exige conferência; mantido na fila, sem gravação.');
 const p=staged.proposals[0],r=p.row;
 if(p.operation!=='review_new'||r.status!=='POSTED'||r.type!=='DEBIT'||r.currency!=='BRL'||!dateOK(r.date)||r.date!==r.dateSP||r.purchaseDate&&r.purchaseDate.slice(0,10)!==r.date||!Number.isSafeInteger(r.cents)||r.cents===0||r.cents>1e12||r.cents< -1e12||r.installment!==null||r.totalInstallments!==null)throw Error('Movimento pendente, alterado, parcelado, repetido ou data ambígua: revisão manual; sem gravação.');
 let method;
 if(p.class==='card_purchase'&&r.accountId===ACCOUNTS.CREDIT&&r.accountType==='CREDIT'&&r.cents>0&&r.operationType==='PURCHASE')method='Nubank Crédito';
 else if(p.class==='bank_activity'&&r.accountId===ACCOUNTS.BANK&&r.accountType==='BANK'&&r.cents<0&&r.operationType==='DEBIT_CARD')method='Débito';
 else throw Error('Tipo de movimento não autorizado na ponte; mantido na fila.');
 if(typeof category!=='string'||!category||typeof r.description!=='string'||!r.description.startsWith('LAB:')||r.description.length>180)throw Error('Escopo fictício/categoria inválida');
 const id='HML-'+await hash(r.accountId+'|'+r.id);
 return {code:{format:'RCF-LANCAMENTO-1',id,date:r.date,description:r.description,category,amount:Math.abs(r.cents),method,installments:1,note:'Inbox de homologação fictícia; revisão manual confirmada.'},known:[clone(r)],card:method==='Nubank Crédito'};
}
export async function fixture(kind){
 const rows=example(kind),accountId=rows[0].accountId,asOf='2026-12-29T23:00:00.000Z';
 const payload={source:'pluggy-v2',kind:'snapshot',accountId,account:null,rows,missing:[],asOf};
 const id='hml-envelope-'+kind+'-v1',dedupe=await hash(canon(payload)),recipient=await keypair(),signer=await signpair();
 const keys={owner:OWNER,recipientPrivate:recipient.privateJwk,recipientPublic:recipient.publicJwk,signerPublic:signer.publicJwk};
 const envelope=await seal({owner:OWNER,id,dedupe,payload,recipient:recipient.publicJwk,signerPrivate:signer.privateJwk,signerPublic:signer.publicJwk,now:new Date(asOf)});
 const row={id,user_id:OWNER,dedupe_key:dedupe,envelope,acked_at:null};
 return {row,keys,async preview(known){if(row.acked_at)throw Error('Envelope já confirmado');if(row.envelope.id!==row.id||row.envelope.owner!==row.user_id||row.envelope.dedupe!==row.dedupe_key)throw Error('ROW_BINDING');const p=await unseal(row.envelope,keys);if(p.asOf!==row.envelope.createdAt)throw Error('TIMESTAMP_BINDING');return propose(p,known)},run(callbacks){return handleEnvelope(row,{keys,...callbacks,now:()=>new Date()})}};
}
