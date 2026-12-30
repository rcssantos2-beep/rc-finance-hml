import { HML_URL, HML_PUBLISHABLE_KEY } from './hml-config.mjs';
const expected = 'https://keaytkilekqitvwpvpwq.supabase.co';
export async function verifyIsolation(fetcher = fetch) {
  if (HML_URL !== expected || !HML_PUBLISHABLE_KEY.startsWith('sb_publishable_')) throw new Error('Configuração de homologação inválida');
  const tests = await Promise.all(['pending_inbox?select=id&limit=1', 'sync_status?select=state&limit=1'].map(async path => {
    const response = await fetcher(`${expected}/rest/v1/${path}`, {
      method:'GET', headers:{apikey:HML_PUBLISHABLE_KEY}, credentials:'omit', cache:'no-store', redirect:'error', signal:AbortSignal.timeout(10000)
    });
    // Denial is expected; a 200 empty row is not evidence of a permission denial.
    if (![401,403].includes(response.status)) return { path:path.split('?')[0], status:response.status, blocked:false };
    const error = await response.json().catch(()=>({}));
    return { path:path.split('?')[0], status:response.status, blocked:error.code === '42501' };
  }));
  return tests;
}
if (typeof document !== 'undefined') {
  const button=document.getElementById('hml-backend-check'), output=document.getElementById('hml-backend-result');
  if (button&&output) button.addEventListener('click',async()=>{
    button.disabled=true; output.textContent='Verificando acesso anônimo ao Supabase de homologação…';
    try { const r=await verifyIsolation(); output.textContent=r.every(t=>t.blocked)?'Acesso anônimo bloqueado nas duas tabelas de homologação. Autenticação real ainda não testada.':'Resultado inesperado: '+r.map(t=>t.path+': HTTP '+t.status).join('; ')+'; não liberar a integração.'; }
    catch { output.textContent='Não foi possível verificar a homologação; não liberar a integração.'; }
    finally { button.disabled=false; }
  });
}
