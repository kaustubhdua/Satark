export function snapshotSections(value) {
  const snapshot = value && typeof value === 'object' && !Array.isArray(value) ? value : { report: value };
  const list = key => Array.isArray(snapshot[key]) ? snapshot[key] : [];
  const render = value => typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  const evidence = list('evidence');
  const findings = list('findings');
  const correlations = list('correlations');
  const caseNotes = list('case_notes');
  const originalFiles = list('original_files');
  const timeline = list('timeline');
  const sections = [{ heading: 'Case overview', body: [
    typeof snapshot.case_id === 'string' ? 'Case: ' + snapshot.case_id : '',
    typeof snapshot.case_title === 'string' ? 'Title: ' + snapshot.case_title : '',
    typeof snapshot.case_status === 'string' ? 'Status: ' + snapshot.case_status + (typeof snapshot.case_severity === 'string' ? ' · Severity: ' + snapshot.case_severity : '') : '',
    typeof snapshot.generated_at === 'string' ? 'Snapshot generated: ' + snapshot.generated_at : '',
    typeof snapshot.source_file === 'string' ? 'Imported source: ' + snapshot.source_file : '',
  ].filter(Boolean).join('\n') || render(snapshot) }];
  const summary = snapshot.summary ?? (snapshot.analysis_snapshot && typeof snapshot.analysis_snapshot === 'object'
    ? snapshot.analysis_snapshot.analysis : undefined);
  if (summary) sections.push({ heading: 'Executive summary', body: render(summary) });
  if (findings.length) sections.push({ heading: 'Findings', body: findings.map((item, index) => {
    const row = item && typeof item === 'object' ? item : { value: item };
    return `${index + 1}. ${String(row.severity || 'review')} · ${String(row.title || row.finding_id || 'Finding')}\n${String(row.detail || row.explanation || row.description || '')}\nEvidence references: ${render(row.refs ?? row.evidence_ids ?? row.evidence_refs ?? [])}`;
  }).join('\n\n') });
  if (evidence.length) sections.push({ heading: 'Evidence ledger', body: evidence.map((item, index) => {
    const row = item && typeof item === 'object' ? item : { value: item };
    return `${index + 1}. ${String(row.timestamp || row.time || 'Time not recorded')} · ${String(row.source || 'Unknown source')} · ${String(row.kind || 'Unknown type')}\n${String(row.summary || row.description || '')}\nID: ${String(row.id || row.evidence_id || 'not supplied')} · SHA-256: ${String(row.browser_digest || row.sha256 || 'not recorded')} · Integrity mismatch: ${String(Boolean(row.integrity_mismatch ?? row.tampered))}`;
  }).join('\n\n') });
  if (originalFiles.length) sections.push({ heading: 'Original files', body: originalFiles.map((item, index) => {
    const row = item && typeof item === 'object' ? item : { value: item };
    return `${index + 1}. ${String(row.filename || 'Evidence file')}\nObserved: ${String(row.observed_at || 'Not recorded')} · ${String(row.size_bytes ?? 'Unknown')} bytes · ${String(row.content_type || 'Unknown type')}\nSHA-256: ${String(row.sha256 || 'Not recorded')}`;
  }).join('\n\n') });
  if (timeline.length) sections.push({ heading: 'Timeline', body: timeline.map(render).join('\n') });
  if (correlations.length) sections.push({ heading: 'Indicator correlation', body: correlations.map((item, i) => `${i + 1}. ${String(item?.reason || render(item))}`).join('\n') });
  if (caseNotes.length) sections.push({ heading: 'Persisted case notes', body: caseNotes.map((n, i) => `${i + 1}. ${String(n?.created_at || '')} — ${String(n?.body || render(n))}`).join('\n') });
  if (typeof snapshot.notes === 'string' && snapshot.notes.trim()) sections.push({ heading: 'Analyst notes', body: snapshot.notes });
  if (Array.isArray(snapshot.limitations)) sections.push({ heading: 'Method and limitations', body: snapshot.limitations.map(render).join('\n') });
  return sections;
}
