'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import LiveResponsePanel from './live-response-panel';
import NativeSensorsPanel from './native-sensors-panel';
import CaseTaskBoard from './case-task-board';
import { filterCases } from '../../lib/case-search.mjs';
import { useLocalMode } from '../local-workspace-panel';
import {
  authenticatedFetch, createCase, getActiveTenant, getSession, listCases, listMyTenants, setActiveTenant,
  type SatarkSession, type SatarkTenant,
} from '../../lib/satark-auth';

type EvidenceRow = { id: string; time: string; source: string; kind: string; summary: string; digest: string; tampered?: boolean; details?: Record<string, unknown>; metadata?: Record<string, unknown> };
type FindingRow = { title: string; detail: string; severity: string; refs: string[] };
type CaseRow = { id: string; tenant_id: string; title: string; status: string; severity: string; assigned_to?: string | null; created_at: string; updated_at: string };
type MemberRow = { user_id: string; email?: string; role: string };
type CaseNote = { id: string; tenant_id: string; case_id: string; body: string; created_by: string; created_at: string };
type AuditRow = { time: string; action: string; detail: string };
type OriginalEvidenceRow = { id: string; source_label: string; event_kind: string; observed_at: string; summary: string; source_sha256: string; size_bytes: number; content_type: string; original_filename: string; created_at: string; metadata?: Record<string, unknown> };

export default function PersistentCasePanel({
  evidence, findings, audit, currentCaseId, importName, onLoaded, onSaved,
}: {
  evidence: EvidenceRow[];
  findings: FindingRow[];
  audit: AuditRow[];
  currentCaseId: string;
  importName: string;
  onLoaded: (caseId: string, evidence: EvidenceRow[], audit: AuditRow[]) => void;
  onSaved: (caseId: string, message: string) => void;
}) {
  const localMode = useLocalMode();
  const [session, setSession] = useState<SatarkSession | null>(null);
  const [tenant, setTenant] = useState<SatarkTenant | null>(null);
  const [cases, setCases] = useState<CaseRow[]>([]);
  const [caseQuery, setCaseQuery] = useState('');
  const [title, setTitle] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [uploadedId, setUploadedId] = useState('');
  const [auditVerification, setAuditVerification] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [jobStatus, setJobStatus] = useState('');
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [memberEmail, setMemberEmail] = useState('');
  const [memberRole, setMemberRole] = useState('analyst');
  const [selectedAssignee, setSelectedAssignee] = useState('');
  const [notes, setNotes] = useState<CaseNote[]>([]);
  const [noteDraft, setNoteDraft] = useState('');
  const [requestedCaseId, setRequestedCaseId] = useState('');
  const [caseListLoaded, setCaseListLoaded] = useState(false);
  const [originalFiles, setOriginalFiles] = useState<OriginalEvidenceRow[]>([]);
  const [fileChecks, setFileChecks] = useState<Record<string, string>>({});

  async function loadOriginalFiles(tenantId: string, caseId: string): Promise<OriginalEvidenceRow[]> {
    const query = new URLSearchParams({ tenant_id: tenantId, case_id: caseId });
    const response = await authenticatedFetch('/api/evidence?' + query);
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !Array.isArray(payload.evidence)) throw new Error('Original evidence files could not be loaded.');
    const rows = payload.evidence.filter((row: unknown): row is OriginalEvidenceRow => {
      if (!row || typeof row !== 'object') return false;
      const item = row as Partial<OriginalEvidenceRow>;
      return typeof item.id === 'string' && typeof item.source_sha256 === 'string' &&
        typeof item.original_filename === 'string' && typeof item.size_bytes === 'number' &&
        typeof item.content_type === 'string' && !(item.metadata && typeof item.metadata.local_evidence_id === 'string');
    });
    setOriginalFiles(rows);
    setFileChecks({});
    return rows;
  }

  async function verifyOriginal(item: OriginalEvidenceRow) {
    if (!tenant || !session) return;
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await authenticatedFetch('/api/evidence/' + encodeURIComponent(item.id) + '/verify?' + new URLSearchParams({ tenant_id: tenant.id }));
      const result = await response.json().catch(() => ({}));
      if (!response.ok && response.status !== 409) throw new Error(typeof result.error === 'string' ? result.error : typeof result.detail === 'string' ? result.detail : 'Integrity verification failed.');
      const matched = result.matched === true;
      setFileChecks(prev => ({ ...prev, [item.id]: (matched ? 'SHA-256 verified' : 'INTEGRITY MISMATCH') + ' · ' + String(result.actual_sha256 || 'digest unavailable') }));
      setMessage((matched ? 'Original file integrity matches' : 'Original file integrity mismatch') + ': ' + item.original_filename + '. A digest match does not prove source authenticity.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Integrity verification failed.'); }
    finally { setBusy(false); }
  }

  async function downloadOriginal(item: OriginalEvidenceRow) {
    if (!tenant || !session) return;
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await authenticatedFetch('/api/evidence/' + encodeURIComponent(item.id) + '/download?' + new URLSearchParams({ tenant_id: tenant.id }));
      if (!response.ok) {
        const result = await response.json().catch(() => ({}));
        throw new Error(typeof result.error === 'string' ? result.error : 'Original evidence download failed or integrity verification did not pass.');
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = item.original_filename.replace(/[^A-Za-z0-9._-]/g, '_').slice(-100) || 'evidence.bin';
      anchor.style.display = 'none';
      document.body.appendChild(anchor); anchor.click(); anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setMessage('Downloaded ' + item.original_filename + (localMode.active
        ? ' after this browser verified its stored SHA-256 digest.'
        : ' after the server verified its stored SHA-256 digest.'));
    } catch (e) { setError(e instanceof Error ? e.message : 'Original evidence download failed.'); }
    finally { setBusy(false); }
  }

  async function refresh() {
    setCaseListLoaded(false);
    const current = await getSession();
    setSession(current);
    if (!current) {
      setTenant(null);
      setCases([]);
      setCaseListLoaded(true);
      setRequestedCaseId('');
      return;
    }
    const memberships = await listMyTenants();
    let active = getActiveTenant();
    if (!active || !memberships.some(x => x.id === active)) {
      active = memberships[0]?.id || null;
      if (active) setActiveTenant(active);
    }
    const selected = memberships.find(x => x.id === active) || null;
    setTenant(selected);
    if (selected) {
      setCases(await listCases(selected.id));
      try {
        const memberResponse = await authenticatedFetch('/api/workspaces/members?tenant_id=' + encodeURIComponent(selected.id));
        const memberPayload = memberResponse.ok ? await memberResponse.json() as { members?: unknown } : {};
        const memberRows = Array.isArray(memberPayload.members) ? memberPayload.members : [];
        setMembers(memberRows.filter((row): row is MemberRow =>
          !!row && typeof row === 'object' && 'user_id' in row && typeof row.user_id === 'string' &&
          'role' in row && typeof row.role === 'string' &&
          (!('email' in row) || typeof row.email === 'string')));
      } catch { setMembers([]); }
    } else {
      setCases([]);
      setMembers([]);
    }
    setCaseListLoaded(true);
  }
  async function addWorkspaceMember() {
    if (!tenant || tenant.role !== 'owner' || !memberEmail.trim()) return;
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await authenticatedFetch('/api/workspaces/members', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant_id: tenant.id, email: memberEmail.trim(), role: memberRole }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof payload?.detail === 'string' ? payload.detail : 'Workspace member could not be added.');
      setMembers(previous => [...previous, payload.member as MemberRow].sort((a,b) => (a.email || '').localeCompare(b.email || '')));
      setMemberEmail('');
      setMessage('Workspace member added. They can now sign in and access this workspace.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Workspace member could not be added.'); }
    finally { setBusy(false); }
  }

  async function changeWorkspaceRole(member: MemberRow, role: string) {
    if (!tenant || tenant.role !== 'owner' || role === member.role) return;
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await authenticatedFetch('/api/workspaces/members', {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant_id: tenant.id, user_id: member.user_id, role }),
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof payload?.detail === 'string' ? payload.detail : 'Workspace role could not be changed.');
      setMembers(previous => previous.map(item => item.user_id === member.user_id ? { ...item, role } : item));
      setMessage('Workspace role updated.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Workspace role could not be changed.'); }
    finally { setBusy(false); }
  }

  async function removeWorkspaceMember(member: MemberRow) {
    if (!tenant || tenant.role !== 'owner') return;
    setBusy(true); setError(''); setMessage('');
    try {
      const query = new URLSearchParams({ tenant_id: tenant.id, user_id: member.user_id });
      const response = await authenticatedFetch('/api/workspaces/members?' + query.toString(), { method: 'DELETE' });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof payload?.detail === 'string' ? payload.detail : 'Workspace member could not be removed.');
      setMembers(previous => previous.filter(item => item.user_id !== member.user_id));
      setMessage('Workspace membership removed.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Workspace member could not be removed.'); }
    finally { setBusy(false); }
  }

  useEffect(() => {
    const requested = new URLSearchParams(window.location.search).get('case_id') || '';
    if (requested) setRequestedCaseId(requested);
    void refresh().catch(e => setError(e instanceof Error ? e.message : 'Could not load workspace.'));
  }, []);

  useEffect(() => {
    if (!requestedCaseId || !tenant || !session || !caseListLoaded || busy) return;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestedCaseId)) {
      setError('The requested case link is invalid. Choose a saved case from this workspace.');
      setRequestedCaseId('');
      return;
    }
    const requested = cases.find(item => item.id === requestedCaseId);
    setRequestedCaseId('');
    window.history.replaceState(window.history.state, '', window.location.pathname);
    if (!requested) {
      setError('That case is not available in the currently selected workspace.');
      return;
    }
    void loadSavedCase(requested);
  }, [requestedCaseId, tenant, session, cases, caseListLoaded, busy]);

  async function persistIncident() {
    if (!tenant || !session) { setError('Sign in and select a workspace before saving an incident.'); return; }
    if (!evidence.length) { setError('Load or import evidence before saving.'); return; }
    setBusy(true); setError(''); setMessage('');
    let caseId = currentCaseId;
    try {
      if (!caseId || !cases.some(c => c.id === caseId)) {
        const created = await createCase(tenant.id, title.trim() || (importName ? 'Imported investigation: ' + importName : 'New FIRSTLIGHT investigation'), 'unknown');
        if (!created || typeof created.id !== 'string') throw new Error('Case was created but the API returned no case ID.');
        caseId = created.id;
      }
      const toSave = evidence.slice(0, 500);
      if (evidence.length > 500) throw new Error('This case contains more than 500 evidence records. Split the import before saving so no evidence is silently omitted.');
      let savedCount = 0;
      let duplicateEvidenceCount = 0;
      for (const item of toSave) {
        if (caseId === currentCaseId && item.metadata?.persisted_by_worker === true) {
          if (item.tampered) throw new Error('Worker-ingested source evidence has an integrity mismatch. Reload the preserved source record before retrying.');
          duplicateEvidenceCount++;
          continue;
        }
        const response = await fetch('/api/evidence/records', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenant_id: tenant.id, case_id: caseId, source_label: item.source, event_kind: item.kind,
            observed_at: item.time, summary: item.summary,
            metadata: { ...(item.metadata || {}), source_details: item.details || {}, local_evidence_id: item.id, browser_record_sha256: item.digest, browser_event_timestamp: item.time, integrity_mismatch: Boolean(item.tampered) },
          }), cache: 'no-store',
        });
        if (response.status === 409) {
          // A conflict is not proof of an identical retry. Compare the persisted
          // browser digest and normalized fields before treating it as idempotent.
          const query = new URLSearchParams({ tenant_id: tenant.id, case_id: caseId });
          const existingResponse = await authenticatedFetch('/api/evidence/records?' + query);
          if (!existingResponse.ok) throw new Error('Evidence already exists, but its stored version could not be checked safely.');
          const existingPayload = await existingResponse.json() as { evidence?: {observed_at:string;source_label:string;event_kind:string;summary:string;metadata:Record<string,unknown>}[] };
          const existingRows = existingPayload.evidence || [];
          const existing = existingRows.find(row => row.metadata?.local_evidence_id === item.id);
          if (!existing ||
              existing.metadata?.browser_record_sha256 !== item.digest ||
              existing.source_label !== item.source ||
              existing.event_kind !== item.kind ||
              existing.summary !== item.summary ||
              Date.parse(existing.observed_at) !== Date.parse(item.time) ||
              Boolean(existing.metadata?.integrity_mismatch) !== Boolean(item.tampered)) {
            throw new Error('Evidence conflict detected: the stored record differs from this version. Nothing was overwritten; review the case before retrying.');
          }
          duplicateEvidenceCount++;
          continue;
        }
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(typeof result.error === 'string' ? result.error : 'An evidence record could not be saved.');
        savedCount++;
      }
      let findingCount = 0;
      let duplicateFindingCount = 0;
      for (const [i, finding] of findings.entries()) {
        const response = await fetch('/api/findings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            tenant_id: tenant.id, case_id: caseId, finding_key: finding.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 160) || 'finding-' + i,
            title: finding.title, severity: finding.severity, detail: finding.detail,
            evidence_refs: finding.refs, source: 'FIRSTLIGHT deterministic rules',
          }), cache: 'no-store',
        });
        if (response.status === 409) {
          const query = new URLSearchParams({ tenant_id: tenant.id, case_id: caseId });
          const existingResponse = await fetch('/api/findings?' + query, {
            cache: 'no-store',
          });
          if (!existingResponse.ok) throw new Error('Finding already exists, but its stored version could not be checked safely.');
          const existingPayload = await existingResponse.json() as {findings?: {finding_key:string;title:string;severity:string;detail:string;evidence_refs:string[];source:string}[]};
          const expectedKey = finding.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 160) || 'finding-' + i;
          const existing = (existingPayload.findings || []).find(row => row.finding_key === expectedKey);
          if (!existing ||
              existing.title !== finding.title ||
              existing.severity !== finding.severity ||
              existing.detail !== finding.detail ||
              existing.source !== 'FIRSTLIGHT deterministic rules' ||
              JSON.stringify(existing.evidence_refs) !== JSON.stringify(finding.refs)) {
            throw new Error('Finding conflict detected: the stored finding differs from this version. Nothing was overwritten; review the case before retrying.');
          }
          duplicateFindingCount++;
          continue;
        }
        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(typeof result.error === 'string' ? result.error : 'A finding could not be saved.');
        findingCount++;
      }
      const storedEvidenceQuery = new URLSearchParams({ tenant_id: tenant.id, case_id: caseId });
      const storedEvidenceResponse = await authenticatedFetch('/api/evidence?' + storedEvidenceQuery);
      const storedEvidencePayload = await storedEvidenceResponse.json().catch(() => ({}));
      if (!storedEvidenceResponse.ok || !Array.isArray(storedEvidencePayload.evidence)) {
        throw new Error('Evidence files could not be checked before report generation. The report was not saved.');
      }
      const originalFiles = storedEvidencePayload.evidence
        .filter((row: unknown) => !!row && typeof row === 'object' && 'original_filename' in row &&
          typeof (row as { original_filename?: unknown }).original_filename === 'string' &&
          !(('metadata' in row) && (row as { metadata?: Record<string, unknown> }).metadata &&
            typeof (row as { metadata: Record<string, unknown> }).metadata.local_evidence_id === 'string'))
        .map((row: OriginalEvidenceRow) => ({
          id: row.id, filename: row.original_filename, source: row.source_label, kind: row.event_kind,
          observed_at: row.observed_at, sha256: row.source_sha256, size_bytes: row.size_bytes,
          content_type: row.content_type,
        }));
      const snapshot = {
        schema_version: 1, generated_at: new Date().toISOString(), case_id: caseId, tenant_id: tenant.id,
        title: title.trim() || (importName ? 'Imported investigation: ' + importName : 'FIRSTLIGHT account-compromise investigation'),
        source_file: importName || null,
        evidence: evidence.map(e => ({ id: e.id, timestamp: e.time, source: e.source, kind: e.kind, summary: e.summary, details: e.details || {}, browser_digest: e.digest, metadata: e.metadata || {}, integrity_mismatch: Boolean(e.tampered) })),
        original_files: originalFiles,
        findings,
        audit_events_visible_in_session: audit.map(event => ({ ...event })),
        limitations: [
          'Report reflects the saved snapshot at generation time; later case changes require a new report.',
          'Browser-calculated record hashes are supporting metadata; uploaded file hashes are calculated server-side.',
          'A matching SHA-256 digest proves byte equality with the recorded upload digest, not source authenticity.',
          'Original-file bytes remain in the evidence store and are not embedded in this report snapshot; file hashes and metadata are included for verification and download.',
          'FIRSTLIGHT deterministic findings are leads for human review, not proof of compromise.',
        ],
      };
      const reportResponse = await fetch('/api/reports', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant_id: tenant.id, case_id: caseId, title: snapshot.title, snapshot }), cache: 'no-store',
      });
      const reportData = await reportResponse.json().catch(() => ({}));
      if (!reportResponse.ok) throw new Error(typeof reportData.error === 'string' ? reportData.error : 'Report snapshot could not be saved.');
      await refresh();
      await loadOriginalFiles(tenant.id, caseId);
      onSaved(caseId, 'Saved case ' + caseId.slice(0, 8) + ': ' + savedCount + ' new evidence records, ' + duplicateEvidenceCount + ' verified identical evidence retries, ' + findingCount + ' new findings, ' + duplicateFindingCount + ' verified identical finding retries, and a reproducible report snapshot.');
      setMessage('Saved case, evidence, findings and report snapshot. Durable database audit events are recorded separately from this browser activity view.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not persist this incident.');
      if (caseId) onSaved(caseId, 'Case exists, but one or more persistence steps failed. Review the error and retry; duplicate records are skipped only after exact stored-content verification.');
    } finally { setBusy(false); }
  }

  async function updateCaseStatus(item: CaseRow, status: string) {
    if (!tenant || !session) return;
    if (!['owner', 'responder'].includes(tenant.role.toLowerCase())) {
      setError('Only workspace owners and responders can change case status.');
      return;
    }
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await fetch('/api/cases', { method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify({id:item.id,tenant_id:tenant.id,status}), cache:'no-store' });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof data.error === 'string' ? data.error : 'Case status could not be updated.');
      setCases(prev=>prev.map(c=>c.id===item.id?{...c,status:data.case.status,updated_at:data.case.updated_at}:c));
      setMessage('Case status updated. The database appended an audit event.');
    } catch(e) { setError(e instanceof Error?e.message:'Case status update failed.'); }
    finally { setBusy(false); }
  }

  async function loadSavedCase(item: CaseRow) {
    if (!tenant || !session) return;
    setBusy(true); setError(''); setMessage('');
    try {
      const query = new URLSearchParams({ tenant_id: tenant.id, case_id: item.id });
      const evidenceResponse = await authenticatedFetch('/api/evidence/records?' + query);
      if (!evidenceResponse.ok) throw new Error('Saved evidence could not be loaded.');
      const evidencePayload = await evidenceResponse.json() as { evidence?: {id:string;observed_at:string;source_label:string;event_kind:string;summary:string;source_sha256:string;metadata:Record<string,unknown>}[] };
      const rows = evidencePayload.evidence || [];
      const mapped = rows.map((row, i) => ({
        id: typeof row.metadata?.local_evidence_id === 'string' ? row.metadata.local_evidence_id : row.id,
        time: typeof row.metadata?.browser_event_timestamp === "string" ? row.metadata.browser_event_timestamp : row.observed_at, source: row.source_label, kind: row.event_kind, summary: row.summary, details: row.metadata?.source_details && typeof row.metadata.source_details === "object" && !Array.isArray(row.metadata.source_details) ? row.metadata.source_details as Record<string, unknown> : {}, metadata: row.metadata,
        // record_sha256 seals the server-side database envelope, not the browser
        // canonical event used by FIRSTLIGHT's integrity verifier. Keep the
        // original browser digest distinct; never substitute a different hash
        // and accidentally make a saved record appear trusted.
        digest: typeof row.metadata?.browser_record_sha256 === 'string' ? row.metadata.browser_record_sha256 : '',
        tampered: Boolean(row.metadata?.integrity_mismatch),
      }));
      const auditQuery = new URLSearchParams({ tenant_id: tenant.id, case_id: item.id });
      const auditResponse = await authenticatedFetch('/api/audit/events?' + auditQuery);
      const auditPayload = auditResponse.ok ? await auditResponse.json() as { events: { action:string; details:Record<string,unknown>; created_at:string }[] } : { events: [] };
      const audit = auditPayload.events.map(a => ({ time:a.created_at, action:a.action, detail:JSON.stringify(a.details) }));
      onLoaded(item.id, mapped, audit);
      await loadOriginalFiles(tenant.id, item.id);
      setSelectedAssignee(item.assigned_to || '');
      try {
        const notesResponse = await fetch('/api/cases/notes?tenant_id=' + encodeURIComponent(tenant.id) + '&case_id=' + encodeURIComponent(item.id), {
          cache: 'no-store',
        });
        const notesPayload = await notesResponse.json().catch(() => ({}));
        setNotes(notesResponse.ok && Array.isArray(notesPayload.notes) ? notesPayload.notes as CaseNote[] : []);
      } catch { setNotes([]); }
      setMessage('Loaded ' + item.title + ' from persistent storage. ' + mapped.length + ' evidence records recovered.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Could not load saved case.'); }
    finally { setBusy(false); }
  }

  async function runDurableInvestigation() {
    if (!tenant || !session || !currentCaseId) {
      setError('Save or load a persistent case before queueing a durable investigation.');
      return;
    }
    setBusy(true); setError(''); setMessage(''); setJobStatus('Queueing investigation…');
    try {
      const queuedResponse = await fetch('/api/firstlight/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: tenant.id, case_id: currentCaseId,
          idempotency_key: crypto.randomUUID(),
        }),
        cache: 'no-store',
      });
      const queued = await queuedResponse.json().catch(() => ({}));
      if (!queuedResponse.ok || !queued.job?.id) {
        throw new Error(typeof queued.error === 'string' ? queued.error : 'The durable investigation could not be queued.');
      }
      const jobId = String(queued.job.id);
      setJobStatus('Job ' + jobId.slice(0, 8) + ' · ' + String(queued.job.status || 'queued'));
      for (let attempt = 0; attempt < 30; attempt++) {
        const statusResponse = await fetch('/api/firstlight/jobs?tenant_id=' + encodeURIComponent(tenant.id) + '&job_id=' + encodeURIComponent(jobId), {
          cache: 'no-store',
        });
        const statusPayload = await statusResponse.json().catch(() => ({}));
        if (!statusResponse.ok || !statusPayload.job) {
          throw new Error(typeof statusPayload.error === 'string' ? statusPayload.error : 'Job status could not be read.');
        }
        const job = statusPayload.job;
        setJobStatus('Job ' + jobId.slice(0, 8) + ' · ' + String(job.status) + ' · attempt ' + String(job.attempts || 0));
        if (job.status === 'succeeded') {
          setMessage((localMode.active ? 'Investigation completed in this browser. ' : 'Durable investigation completed. ') + 'Result and report hashes are persisted; reload the case to review saved findings.');
          return;
        }
        if (job.status === 'failed' || job.status === 'cancelled') {
          throw new Error('Durable investigation ' + job.status + (job.error_code ? ': ' + job.error_code : '.'));
        }
        await new Promise(resolve => setTimeout(resolve, 2000));
      }
      setMessage('The job remains queued or running. Its status is durable; check again after the private worker processes it.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Durable investigation failed.');
    } finally { setBusy(false); }
  }

  async function assignCase() {
    if (!tenant || !session || !currentCaseId || !cases.some(c => c.id === currentCaseId)) {
      setError('Load a saved case before assigning it.');
      return;
    }
    if (!['owner', 'responder'].includes(tenant.role)) {
      setError('Only workspace owners and responders can assign cases.');
      return;
    }
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await fetch('/api/cases', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: currentCaseId, tenant_id: tenant.id, assigned_to: selectedAssignee || null }),
        cache: 'no-store',
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof result.error === 'string' ? result.error : 'Case assignment failed.');
      setCases(prev => prev.map(item => item.id === currentCaseId ? { ...item, assigned_to: result.case.assigned_to ?? null } : item));
      setMessage(selectedAssignee ? 'Case assigned. The assignment change was added to the audit chain.' : 'Case unassigned. The change was added to the audit chain.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Case assignment failed.'); }
    finally { setBusy(false); }
  }

  async function addCaseNote() {
    if (!tenant || !session || !currentCaseId || !cases.some(c => c.id === currentCaseId)) {
      setError('Load a saved case before adding an analyst note.');
      return;
    }
    if (!noteDraft.trim() || noteDraft.trim().length > 4000) {
      setError('Notes must contain 1–4000 characters.');
      return;
    }
    setBusy(true); setError(''); setMessage('');
    try {
      const response = await fetch('/api/cases/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenant_id: tenant.id, case_id: currentCaseId, body: noteDraft.trim() }),
        cache: 'no-store',
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result.note) throw new Error(typeof result.error === 'string' ? result.error : 'Note could not be saved.');
      setNotes(prev => [...prev, result.note as CaseNote]);
      setNoteDraft('');
      setMessage('Analyst note saved as an immutable record and added to the audit chain.');
    } catch (e) { setError(e instanceof Error ? e.message : 'Note could not be saved.'); }
    finally { setBusy(false); }
  }

  async function uploadOriginal() {
    if (!tenant || !session || !currentCaseId || !file) { setError('Select a workspace, load a saved case, and choose a file first.'); return; }
    setBusy(true); setError(''); setMessage('');
    try {
      const form = new FormData();
      form.set('file', file); form.set('tenant_id', tenant.id); form.set('case_id', currentCaseId);
      form.set('source_label', file.name.slice(0,160)); form.set('event_kind', 'source_file');
      form.set('observed_at', new Date().toISOString()); form.set('summary', 'Private original evidence file uploaded through FIRSTLIGHT.');
      const response = await fetch('/api/evidence', { method:'POST', body:form, cache:'no-store' });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof result.error === 'string' ? result.error : 'Private evidence upload failed.');
      setUploadedId(result.evidence.id);
      setMessage(localMode.active
        ? 'Original evidence saved in this browser only. SHA-256: ' + result.evidence.source_sha256
        : 'Private file uploaded. Server SHA-256: ' + result.evidence.source_sha256);
      await loadOriginalFiles(tenant.id, currentCaseId);
      setFile(null);
    } catch (e) { setError(e instanceof Error ? e.message : 'Private evidence upload failed.'); }
    finally { setBusy(false); }
  }

  async function verifyAuditChain() {
    if (!tenant || !session) return;
    setBusy(true); setError(''); setAuditVerification('');
    try {
      const response = await fetch('/api/audit/verify?tenant_id=' + encodeURIComponent(tenant.id), { cache:'no-store' });
      const result = await response.json().catch(() => ({}));
      if (!response.ok && response.status !== 409) throw new Error(typeof result.error === 'string' ? result.error : 'Audit verification failed.');
      setAuditVerification((result.chain_valid ? 'Audit chain valid' : 'Audit chain invalid') + ' · ' + result.events_checked + ' events checked' + (result.verified_at ? ' · verified ' + result.verified_at : '') + (result.failed_event_id ? ' · first failing event ' + result.failed_event_id : ''));
    } catch (e) { setError(e instanceof Error ? e.message : 'Audit verification failed.'); }
    finally { setBusy(false); }
  }

  const visibleCases = filterCases(cases, caseQuery);

  return <section className="persistent-case-panel panel" aria-labelledby="persistent-case-heading">
    <div className="panel-heading"><div><div className="panel-kicker">{localMode.active ? 'Case workspace' : 'Persistent case workspace'}</div><h2 id="persistent-case-heading">{localMode.active ? 'Save this case on your device' : 'Save beyond this browser session'}</h2></div><span className={session ? 'safe-chip' : 'review-chip'}>{localMode.active ? 'This device' : session ? 'Authenticated' : 'Local mode'}</span></div>
    {!session ? <p className="empty-state">Sign in to create saved cases, upload original evidence, and use guarded response controls. <Link href="/login">Sign in or create a workspace</Link>.</p> : !tenant ? <p className="empty-state">This account has no workspace membership. <Link href="/login">Create a workspace</Link> to begin.</p> : <>
      <p className="hint">Workspace: <strong>{tenant.name}</strong> · role: {tenant.role}. {localMode.active ? 'Stored in this browser only; nothing is uploaded.' : 'Case and evidence access is checked by the SATARK backend against workspace membership.'}</p>
      <div className="persistent-controls">
        <label className="field-label" htmlFor="persistent-case-title">Incident title</label>
        <input id="persistent-case-title" maxLength={240} value={title} onChange={e=>setTitle(e.target.value)} placeholder="Describe this incident" />
        <button className="btn btn-primary" type="button" disabled={busy || !evidence.length} onClick={()=>void persistIncident()}>{busy?'Saving…':'Save case, evidence, findings & report'}</button>
        {currentCaseId && cases.some(c => c.id === currentCaseId) && <Link className="btn btn-secondary" href={'/reports?case_id=' + encodeURIComponent(currentCaseId)}>Review and export this case’s reports</Link>}
        <button className="btn btn-secondary" type="button" disabled={busy || !currentCaseId || !cases.some(c => c.id === currentCaseId) || !['owner','responder','analyst'].includes(tenant.role)} onClick={()=>void runDurableInvestigation()}>{busy && jobStatus.startsWith('Queueing') ? (localMode.active ? 'Investigating…' : 'Queueing…') : (localMode.active ? 'Run full investigation' : 'Run durable investigation')}</button>
        {localMode.active && <p className="hint">Runs all ten FIRSTLIGHT rules in this browser over the saved evidence, then saves the findings and a sealed report. Nothing leaves your device.</p>}
      </div>
      {jobStatus && <p className="hint" role="status">{jobStatus}</p>}
      {tenant.role === 'owner' && !localMode.active && <div className="private-upload" aria-labelledby="workspace-members-heading">
        <strong id="workspace-members-heading">Workspace members & roles</strong>
        <p className="hint">Add an existing SATARK account by email. Invitations for accounts that have not registered are not enabled yet. Keep at least one owner in the workspace.</p>
        <label className="field-label" htmlFor="workspace-member-email">Account email</label>
        <input id="workspace-member-email" type="email" maxLength={254} value={memberEmail} onChange={e=>setMemberEmail(e.target.value)} disabled={busy} placeholder="teammate@example.com" />
        <label className="field-label" htmlFor="workspace-member-role">Initial role</label>
        <select id="workspace-member-role" value={memberRole} onChange={e=>setMemberRole(e.target.value)} disabled={busy}>
          <option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="responder">Responder</option><option value="owner">Owner</option>
        </select>
        <button className="btn btn-secondary" type="button" disabled={busy || !memberEmail.trim()} onClick={()=>void addWorkspaceMember()}>Add workspace member</button>
        <div className="case-notes-list">{members.map(member=><div className="case-note" key={member.user_id}>
          <p><strong>{member.email || member.user_id.slice(0,8)}</strong> · {member.user_id === session.user.id ? 'You' : 'Member'}</p>
          <div className="actions">
            <label className="sr-only" htmlFor={'workspace-role-'+member.user_id}>Role for {member.email || member.user_id}</label>
            <select id={'workspace-role-'+member.user_id} value={member.role} disabled={busy} onChange={e=>void changeWorkspaceRole(member,e.target.value)}>
              <option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="responder">Responder</option><option value="owner">Owner</option>
            </select>
            <button className="mini-btn" type="button" disabled={busy} onClick={()=>void removeWorkspaceMember(member)}>Remove</button>
          </div>
        </div>)}</div>
      </div>}
      {currentCaseId && cases.some(c => c.id === currentCaseId) && <>
        <div className="private-upload">
          <label className="field-label" htmlFor="case-assignee">Assign case (owner/responder only)</label>
          <select id="case-assignee" value={selectedAssignee} disabled={busy || !['owner','responder'].includes(tenant.role)} onChange={e=>setSelectedAssignee(e.target.value)}>
            <option value="">Unassigned</option>
            {members.map(member=><option key={member.user_id} value={member.user_id}>{member.role} · {member.user_id.slice(0,8)}</option>)}
          </select>
          <button className="btn btn-secondary" type="button" disabled={busy || !['owner','responder'].includes(tenant.role)} onClick={()=>void assignCase()}>Save assignment</button>
        </div>
        <CaseTaskBoard tenantId={tenant.id} caseId={currentCaseId} role={tenant.role} members={members} localOnly={localMode.active} />
        <NativeSensorsPanel tenantId={tenant.id} caseId={currentCaseId} role={tenant.role} localOnly={localMode.active} />
        <LiveResponsePanel tenantId={tenant.id} caseId={currentCaseId} userId={session.user.id} role={tenant.role} />
        <div className="private-upload" aria-labelledby="original-evidence-heading">
          <strong id="original-evidence-heading">Original evidence files</strong>
          <p className="hint">Original uploads are stored separately from normalized event records. Downloads are served only after stored-byte SHA-256 verification; matching digests do not establish source authenticity.</p>
          {originalFiles.length ? <div className="case-notes-list">{originalFiles.map(item=><article className="case-note" key={item.id}>
            <p><strong>{item.original_filename}</strong> · {item.source_label} · {item.event_kind}</p>
            <small>{item.size_bytes.toLocaleString()} bytes · {item.content_type} · {item.source_sha256}</small>
            {fileChecks[item.id] && <p className={fileChecks[item.id].startsWith('SHA-256 verified')?'success-message':'error-message'} role="status">{fileChecks[item.id]}</p>}
            <div className="actions"><button className="mini-btn" type="button" disabled={busy} onClick={()=>void verifyOriginal(item)}>Verify SHA-256</button><button className="mini-btn" type="button" disabled={busy} onClick={()=>void downloadOriginal(item)}>Download verified original</button></div>
          </article>)}</div> : <p className="empty-state">No original files have been uploaded to this case yet.</p>}
        </div>
        <div className="private-upload">
          <strong>Immutable analyst notes</strong>
          <div className="case-notes-list">{notes.length ? notes.map(note=><article className="case-note" key={note.id}><p>{note.body}</p><small>{new Date(note.created_at).toLocaleString()} · {note.created_by.slice(0,8)}</small></article>) : <p className="empty-state">No notes yet.</p>}</div>
          <label className="field-label" htmlFor="case-note-draft">Add note</label>
          <textarea id="case-note-draft" maxLength={4000} rows={3} value={noteDraft} onChange={e=>setNoteDraft(e.target.value)} disabled={busy} placeholder="Record an observation, decision, or evidence limitation." />
          <button className="btn btn-secondary" type="button" disabled={busy || !noteDraft.trim() || !['owner','responder','analyst'].includes(tenant.role)} onClick={()=>void addCaseNote()}>Add immutable note</button>
          <p className="hint">Notes cannot be edited or deleted through the application. Their digest and author are recorded in the tenant audit chain.</p>
        </div>
      </>}
      <div className="saved-cases"><strong>Saved cases</strong><label className="field-label" htmlFor="saved-case-search">Search cases by title, ID, status, severity or assignee</label><input id="saved-case-search" type="search" maxLength={120} value={caseQuery} onChange={e=>setCaseQuery(e.target.value)} placeholder="Search this workspace’s cases" />{tenant && !['owner','responder'].includes(tenant.role.toLowerCase()) && <p className="hint">Only workspace owners and responders can change case status.</p>}{visibleCases.length ? visibleCases.map(item=><div className="saved-case-row" key={item.id}><button type="button" className="workspace-choice" disabled={busy} onClick={()=>void loadSavedCase(item)}><span><strong>{item.title}</strong><small>{item.status} · {item.severity} · updated {new Date(item.updated_at).toLocaleString()}</small></span><span aria-hidden="true">→</span></button><label className="sr-only" htmlFor={'status-'+item.id}>Update status for {item.title}</label><select id={'status-'+item.id} value={item.status} disabled={busy || !tenant || !['owner','responder'].includes(tenant.role.toLowerCase())} onChange={e=>void updateCaseStatus(item,e.target.value)}><option value="open">Open</option><option value="contained">Contained</option><option value="resolved">Resolved</option><option value="archived">Archived</option></select></div>) : <p className="empty-state">{cases.length ? 'No saved cases match this search.' : 'No saved cases yet. Load or import evidence and save the incident.'}</p>}</div>
        <div className="private-upload"><div className="panel-heading"><strong>Evidence intake & audit</strong><button className="mini-btn" type="button" disabled={busy} onClick={()=>void verifyAuditChain()}>Verify audit chain</button></div>{auditVerification && <p className={auditVerification.startsWith('Audit chain valid')?'success-message':'error-message'} role="status">{auditVerification}</p>}<label className="field-label" htmlFor="private-evidence-file">{localMode.active ? 'Attach original evidence' : 'Upload original evidence privately'}</label><input id="private-evidence-file" type="file" onChange={e=>setFile(e.currentTarget.files?.[0] || null)} disabled={busy} /><p className="hint">Maximum 4 MiB. {localMode.active ? 'Your browser hashes the file (SHA-256) and keeps it on this device.' : 'The server hashes uploaded bytes and stores them in private evidence storage.'} A saved case must be selected first.</p><div className="actions"><button className="btn btn-secondary" type="button" disabled={busy || !file || !currentCaseId} onClick={()=>void uploadOriginal()}>{localMode.active ? 'Attach file' : 'Upload private file'}</button></div></div>
    </>}
    {error && <p className="error-message" role="alert">{error}</p>}
    {message && <p className="success-message" role="status">{message}</p>}
  </section>;
}
