'use client';

import { useEffect, useState } from 'react';
import { getActiveTenant, getSession, listCases, listMyTenants, setActiveTenant, type SatarkSession, type SatarkTenant } from '../../lib/satark-auth';
import { createReportPdf } from '../../lib/create-report-pdf';
import { snapshotSections } from '../../lib/report-snapshot-sections.mjs';
import { correlateEvidence } from '../../lib/firstlight-correlation.mjs';
import { useLocalMode } from '../local-workspace-panel';

type CaseRow = { id:string; title:string; status:string; severity:string; updated_at:string };
type ReportRow = { id:string; tenant_id?:string; case_id:string; title:string; report_version:number; snapshot_sha256:string; created_at:string };
function saveJson(name:string,value:unknown) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+'\n'],{type:'application/json;charset=utf-8'}));
  const a=document.createElement('a');a.href=url;a.download=name;a.style.display='none';document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),1000);
}

export default function PersistentReports({notes,analysis}:{notes:string;analysis:unknown}) {
  const localMode=useLocalMode();
  const [session,setSession]=useState<SatarkSession|null>(null);
  const [tenant,setTenant]=useState<SatarkTenant|null>(null);
  const [cases,setCases]=useState<CaseRow[]>([]);
  const [caseId,setCaseId]=useState('');
  const [reports,setReports]=useState<ReportRow[]>([]);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');

  async function loadReports(tenantId:string,id:string,token?:string) {
    const headers:Record<string,string>={};
    if(token)headers.Authorization='Bearer '+token;
    const response=await fetch('/api/reports?tenant_id='+encodeURIComponent(tenantId)+'&case_id='+encodeURIComponent(id),{headers,cache:'no-store'});
    const data=await response.json().catch(()=>({}));
    if(!response.ok)throw new Error(typeof data.error==='string'?data.error:'Could not load persistent reports.');
    setReports(Array.isArray(data.reports)?data.reports:[]);
  }
  async function initialize() {
    const current=await getSession();setSession(current);
    if(!current)return;
    const memberships=await listMyTenants();
    let id=getActiveTenant();
    if(!id||!memberships.some(x=>x.id===id)){id=memberships[0]?.id||null;if(id)setActiveTenant(id);}
    const selected=memberships.find(x=>x.id===id)||null;setTenant(selected);
    if(!selected)return;
    const items=await listCases(selected.id) as CaseRow[];setCases(items);
    if(items.length){
      const requested=new URLSearchParams(window.location.search).get('case_id');
      const active=items.find(item=>item.id===requested)?.id||items[0].id;
      setCaseId(active);await loadReports(selected.id,active,current.access_token);
    }
  }
  useEffect(()=>{void initialize().catch(e=>setError(e instanceof Error?e.message:'Could not initialize report workspace.'));},[]);

  async function chooseCase(id:string) {
    setCaseId(id);setReports([]);setError('');setNotice('');
    if(!tenant||!session||!id)return;
    setBusy(true);try{await loadReports(tenant.id,id,session.access_token);}catch(e){setError(e instanceof Error?e.message:'Could not load reports.');}finally{setBusy(false);}
  }
  async function saveSnapshot() {
    if(!tenant||(!session&&!localMode.active)||!caseId){setError(localMode.active?'Create or select a local case before saving a report.':'Sign in and select a saved case before saving a report.');return;}
    setBusy(true);setError('');setNotice('');
    try{
      const headers:Record<string,string>={};
      if(session?.access_token)headers.Authorization='Bearer '+session.access_token;
      const q='tenant_id='+encodeURIComponent(tenant.id)+'&case_id='+encodeURIComponent(caseId);
      const [evRes, fdRes, noteRes] = await Promise.all([
        fetch('/api/evidence?'+q,{headers,cache:'no-store'}).then(r=>r.ok?r.json():{}).catch(()=>({})) as Promise<Record<string,unknown>>,
        fetch('/api/findings?'+q,{headers,cache:'no-store'}).then(r=>r.ok?r.json():{}).catch(()=>({})) as Promise<Record<string,unknown>>,
        fetch('/api/cases/notes?'+q,{headers,cache:'no-store'}).then(r=>r.ok?r.json():{}).catch(()=>({})) as Promise<Record<string,unknown>>,
      ]);
      const evidenceRows = Array.isArray(evRes?.evidence) ? (evRes.evidence as Record<string,unknown>[]).slice(0, 100) : [];
      const findingRows = Array.isArray(fdRes?.findings) ? (fdRes.findings as Record<string,unknown>[]).slice(0, 100) : [];
      const noteRows = Array.isArray(noteRes?.notes) ? (noteRes.notes as Record<string,unknown>[]).slice(0, 50) : [];
      if(!notes.trim()&&!analysis&&!evidenceRows.length&&!findingRows.length&&!noteRows.length){
        setError('Add investigation notes, run an analysis, or attach case evidence/findings before saving.');
        return;
      }
      const selectedCase = cases.find(c=>c.id===caseId);
      const correlations = correlateEvidence(evidenceRows.map((e:Record<string,unknown>)=>({
        id: e.id, source: e.source_label || e.source, summary: e.summary,
        details: e.metadata && typeof e.metadata==='object' ? (e.metadata as Record<string,unknown>).source_details || e.metadata : {},
      })));
      const snapshot={
        schema_version:1,
        generated_at:new Date().toISOString(),
        case_id:caseId,
        case_title:selectedCase?.title,
        case_status:selectedCase?.status,
        case_severity:selectedCase?.severity,
        tenant_id:tenant.id,
        evidence:evidenceRows.map((e:Record<string,unknown>)=>({
          id:e.id, timestamp:e.observed_at, source:e.source_label, kind:e.event_kind,
          summary:e.summary, sha256:e.source_sha256,
        })),
        findings:findingRows,
        correlations,
        case_notes:noteRows.map((n:Record<string,unknown>)=>({created_at:n.created_at, body:n.body})),
        notes:notes.trim(),
        analysis_snapshot:analysis,
        limitations:[
          'Report is an immutable snapshot of the persisted case evidence, findings, and notes at generation time.',
          'AI or deterministic analysis results are triage findings and are not independently verified facts.',
          'The report digest detects snapshot changes relative to the saved digest; it does not prove source authenticity.',
        ],
      };
      const postHeaders:Record<string,string>={'Content-Type':'application/json', ...headers};
      const response=await fetch('/api/reports',{method:'POST',headers:postHeaders,body:JSON.stringify({tenant_id:tenant.id,case_id:caseId,title:(selectedCase?.title?selectedCase.title+' — ':'')+'SATARK investigation review',snapshot}),cache:'no-store'});
      const data=await response.json().catch(()=>({}));
      if(!response.ok)throw new Error(typeof data.error==='string'?data.error:'Could not save report snapshot.');
      await loadReports(tenant.id,caseId,session?.access_token);
      setNotice(localMode.active
        ? 'Saved report snapshot on this device. Case-backed SHA-256: '+(data.report?.snapshot_sha256||data.snapshot_sha256)
        : 'Saved immutable case-backed report snapshot. SHA-256: '+(data.report?.snapshot_sha256||data.snapshot_sha256));
    }catch(e){setError(e instanceof Error?e.message:'Could not save report snapshot.');}
    finally{setBusy(false);}
  }
  async function downloadSnapshot(item:ReportRow, format:'json'|'pdf'|'html'='json') {
    if(!session&&!localMode.active)return;
    setBusy(true);setError('');setNotice('');
    try{
      const headers:Record<string,string>={};
      if(session?.access_token)headers.Authorization='Bearer '+session.access_token;
      const response=await fetch('/api/reports/'+encodeURIComponent(item.id)+'?tenant_id='+encodeURIComponent(item.tenant_id||tenant?.id||''),{headers,cache:'no-store'});
      const data=await response.json().catch(()=>({}));
      if(!response.ok)throw new Error(typeof data.error==='string'?data.error:'Report could not be retrieved or its digest did not match.');
      if(data.integrity?.matched!==true || typeof data.integrity?.actual_sha256!=='string') throw new Error('The saved report integrity check did not pass; export was stopped.');
      const snapshot = data.report?.snapshot ?? data.snapshot ?? data;
      const allSections = [
        ...snapshotSections(snapshot),
        {heading:'Integrity',body:'Algorithm: SHA-256\nExpected: '+data.integrity.expected_sha256+'\nCalculated: '+data.integrity.actual_sha256+'\nMatched: true'},
      ];
      if(format==='pdf') {
        await createReportPdf(item.title, allSections, 'satark-report-'+item.id);
        setNotice(localMode.active
          ? 'Retrieved the device-saved report, verified its stored SHA-256 digest, and downloaded the PDF.'
          : 'Retrieved the saved report, verified its SHA-256 digest, and downloaded the PDF.');
      } else if(format==='html') {
        const esc = (s:string) => s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
        const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(item.title)}</title><style>body{font-family:system-ui,-apple-system,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#182235;line-height:1.5}h1{color:#5126d7}h2{color:#5126d7;border-bottom:1px solid #e2e8f0;padding-bottom:4px;margin-top:24px}pre{white-space:pre-wrap;font-family:inherit;margin:0}</style></head><body><h1>${esc(item.title)}</h1><p>Generated ${esc(item.created_at)} · v${item.report_version} · SHA-256 ${esc(data.integrity.actual_sha256)}</p>${allSections.map(s=>`<section><h2>${esc(s.heading)}</h2><pre>${esc(s.body)}</pre></section>`).join('\n')}</body></html>`;
        const url=URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}));
        const a=document.createElement('a');a.href=url;a.download='satark-report-'+item.id+'.html';a.style.display='none';document.body.appendChild(a);a.click();a.remove();window.setTimeout(()=>URL.revokeObjectURL(url),1000);
        setNotice('Retrieved report snapshot, verified its SHA-256 digest, and downloaded HTML.');
      } else {
        saveJson('satark-report-'+item.id+'.json',data);
        setNotice('Retrieved report snapshot and verified its SHA-256 digest: '+data.integrity.actual_sha256);
      }
    }catch(e){setError(e instanceof Error?e.message:'Report retrieval failed.');}
    finally{setBusy(false);}
  }

  return <section className="form-panel persistent-reports" aria-labelledby="persistent-reports-title">
    <div className="panel-heading"><div><div className="panel-kicker">{localMode.active?'Device-saved reports':'Server-saved reports'}</div><h2 id="persistent-reports-title">{localMode.active?'This device report archive':'Reproducible snapshots'}</h2></div><span className={localMode.active?'review-chip':session?'safe-chip':'review-chip'}>{localMode.active?'This device':session?'Authenticated':'Sign in required'}</span></div>
    {!session&&!localMode.active?<p className="empty-state">Sign in to save reports against persistent cases. <a href="/login">Open workspace access →</a></p>:!tenant?<p className="empty-state">{localMode.active?'The local workspace is still starting. Reload this page to try again.':'No workspace membership is available.'} {!localMode.active&&<a href="/login">Create a workspace →</a>}</p>:<>
      <p className="hint">Workspace: {tenant.name}. {localMode.active?'Snapshots and SHA-256 checks are stored in this browser profile. Export a device backup regularly; local hashes do not prevent a device owner from changing their data.':'Each saved report is an immutable snapshot with a server-generated SHA-256 digest.'}</p>
      <label className="field-label" htmlFor="report-case-select">Attach report to case</label>
      <select id="report-case-select" value={caseId} onChange={e=>void chooseCase(e.target.value)} disabled={busy||!cases.length}>
        {!cases.length&&<option value="">No saved cases available</option>}
        {cases.map(item=><option key={item.id} value={item.id}>{item.title} · {item.status}</option>)}
      </select>
      <button className="btn btn-primary" type="button" onClick={()=>void saveSnapshot()} disabled={busy||!caseId}>{busy?'Working…':'Save notes and analysis as report'}</button>
      <div className="saved-cases"><strong>Saved report history</strong>{reports.length?reports.map(item=><div className="report-history-row" key={item.id}><div><strong>{item.title}</strong><small>{new Date(item.created_at).toLocaleString()} · v{item.report_version} · {item.snapshot_sha256.slice(0,16)}…</small></div><button className="mini-btn" type="button" disabled={busy} onClick={()=>void downloadSnapshot(item)}>Verify &amp; export JSON</button><button className="mini-btn" type="button" disabled={busy} onClick={()=>void downloadSnapshot(item,'html')}>Verify &amp; save HTML</button><button className="mini-btn" type="button" disabled={busy} onClick={()=>void downloadSnapshot(item,'pdf')}>Verify &amp; save PDF</button></div>):<p className="empty-state">No persistent report snapshots for this case yet.</p>}</div>
    </>}
    {error&&<p className="error-message" role="alert">{error}</p>}
    {notice&&<p className="success-message" role="status">{notice}</p>}
  </section>;
}
