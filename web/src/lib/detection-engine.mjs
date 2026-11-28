/**
 * SATARK detection engine: a small, dependency-free decoder + rule engine that
 * turns raw Linux auth/syslog lines into explainable alerts. It replaces the need
 * for an external SIEM for first-pass triage. Rules are plain data (see RULES) so
 * they can be reviewed, versioned and extended. Alerts are triage signals, not
 * verdicts; ATT&CK ids are investigation context only.
 */

export const ENGINE_VERSION = '1.0.0';
export const MAX_LINES = 20_000;

/** Decode one syslog / auth.log / ISO-timestamped line into structured fields. */
export function decodeLine(line, index = 0, year = new Date().getUTCFullYear()) {
  if (typeof line !== 'string') return null;
  const text = line.trim().slice(0, 2000);
  if (!text) return null;
  let timestamp = null;
  let rest = text;
  const iso = text.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(.*)$/);
  const sys = text.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(.*)$/);
  if (iso) {
    const t = Date.parse(iso[1]);
    if (Number.isFinite(t)) timestamp = new Date(t).toISOString();
    rest = iso[2];
  } else if (sys) {
    const t = Date.parse(`${sys[1]} ${sys[2]} ${year} ${sys[3]} UTC`);
    if (Number.isFinite(t)) timestamp = new Date(t).toISOString();
    rest = sys[4];
  }
  const prog = rest.match(/^(?:\S+\s+)?([A-Za-z0-9_.\/-]+)(?:\[(\d+)\])?:\s*(.*)$/);
  const program = prog ? prog[1] : '';
  const message = prog ? prog[3] : rest;
  const fields = {};
  const ip = message.match(/\bfrom\s+((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,39})\b/i);
  if (ip) fields.srcip = ip[1];
  const user =
    message.match(/(?:Failed password|Accepted \w+) for (?:invalid user )?(\S+)/i) ||
    message.match(/Invalid user (\S+)/i) ||
    message.match(/\buser[= ]+'?([A-Za-z0-9._-]+)'?/i) ||
    message.match(/^\s*(\S+)\s*:.*COMMAND=/);
  if (user) fields.user = user[1];
  const target = message.match(/USER=(\S+)/);
  if (target) fields.target_user = target[1];
  const cmd = message.match(/COMMAND=(.*)$/);
  if (cmd) fields.command = cmd[1].trim().slice(0, 300);
  return { index, timestamp, program, message, fields, raw: text };
}

/**
 * Rule schema: { id, title, severity, level, attack[], match: RegExp, program?: RegExp,
 *   group?: field name, frequency?: {count, windowSeconds}, explain, limitation }
 * Single-event rules fire per matching line; frequency rules fire once per group value
 * when `count` matches occur within `windowSeconds`.
 */
export const RULES = [
  {
    id: 'SR-SSH-001', title: 'Repeated failed SSH logins from one source', severity: 'high', attack: ['T1110'],
    match: /Failed password|authentication failure|Invalid user/i, group: 'srcip',
    frequency: { count: 5, windowSeconds: 300 },
    explain: 'Five or more failed authentications from the same address within five minutes suggest password guessing.',
    limitation: 'A mistyped password or a shared NAT address can look similar.',
  },
  {
    id: 'SR-SSH-002', title: 'Successful login after repeated failures', severity: 'critical', attack: ['T1110', 'T1078'],
    sequence: { first: 'SR-SSH-001', then: /Accepted (?:password|publickey)/i, group: 'srcip' },
    explain: 'A login succeeded from an address that had just triggered the failed-login rule, which can mean guessed credentials.',
    limitation: 'The user may simply have recovered their password; confirm with them.',
  },
  {
    id: 'SR-SSH-003', title: 'Login attempt for a non-existent user', severity: 'low', attack: ['T1110.001'],
    match: /Invalid user (?!root\b)\S+/i,
    explain: 'Attempts against accounts that do not exist are typical of automated scanning.',
    limitation: 'Background internet noise; low value alone.',
  },
  {
    id: 'SR-SSH-004', title: 'Direct root SSH login', severity: 'medium', attack: ['T1078.003'],
    match: /Accepted (?:password|publickey) for root\b/i,
    explain: 'Root logging in directly over SSH bypasses per-user accountability.',
    limitation: 'Some environments permit it deliberately.',
  },
  {
    id: 'SR-PRIV-001', title: 'Sudo used to open a root shell', severity: 'medium', attack: ['T1548.003'],
    match: /COMMAND=(?:\/bin\/|\/usr\/bin\/)?(?:bash|sh|zsh|su)\b(?:\s|$)/i, program: /sudo/i,
    explain: 'Running a shell through sudo gives an interactive root session with less command-level logging.',
    limitation: 'Common for administrators; check who and when.',
  },
  {
    id: 'SR-PRIV-002', title: 'Sudo failed authentication', severity: 'medium', attack: ['T1548.003'],
    match: /sudo:.*(?:authentication failure|incorrect password attempts|NOT in sudoers)|NOT in sudoers/i,
    explain: 'A user tried to use sudo without permission or with the wrong password.',
    limitation: 'May be a typo.',
  },
  {
    id: 'SR-ACCT-001', title: 'Local account created or modified', severity: 'medium', attack: ['T1136.001', 'T1098'],
    match: /\b(?:useradd|usermod|adduser|groupadd|passwd)\b.*(?:new user|name=|add .* to group|changed|password changed)|new user: name=/i,
    explain: 'Account creation or privilege changes are a common persistence step.',
    limitation: 'Routine administration produces the same lines.',
  },
  {
    id: 'SR-ACCT-002', title: 'User added to a privileged group', severity: 'high', attack: ['T1098'],
    match: /add '?\S+'? to (?:group|shadow group) '?(?:sudo|wheel|admin|root|docker)'?|to group (?:sudo|wheel|admin|docker)\b/i,
    explain: 'Membership of sudo, wheel, admin or docker grants root-equivalent power.',
    limitation: 'Verify the change request.',
  },
  {
    id: 'SR-CRON-001', title: 'Crontab modified', severity: 'medium', attack: ['T1053.003'],
    match: /crontab\[\d+\]: \((\S+)\) (?:REPLACE|BEGIN EDIT|END EDIT)|\(root\) (?:REPLACE|EDIT)/i,
    explain: 'Scheduled jobs are a common persistence mechanism.',
    limitation: 'Normal for maintenance.',
  },
  {
    id: 'SR-SVC-001', title: 'New systemd service or timer created', severity: 'medium', attack: ['T1543.002'],
    match: /systemd\[\d+\]:.*(?:Created slice|Started)\s+.*\.(?:service|timer)\b.*(?:\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)|new unit|Unit .* from .*\/(?:tmp|dev\/shm)/i,
    explain: 'A service started from a world-writable directory is suspicious.',
    limitation: 'Heuristic; inspect the unit file.',
  },
  {
    id: 'SR-LOG-001', title: 'Log cleared or auditing stopped', severity: 'high', attack: ['T1070.002', 'T1562.001'],
    match: /auditd.*(?:stopp|exit)|journald.*(?:vacuum|rotat).*(?:force)|(?:truncat|clear|wipe)\w*\s+.*\/var\/log/i,
    explain: 'Stopping auditing or wiping logs reduces visibility, often to hide activity.',
    limitation: 'Routine rotation can look similar.',
  },
  {
    id: 'SR-NET-001', title: 'Download piped into a shell', severity: 'high', attack: ['T1105', 'T1059.004'],
    match: /(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i,
    explain: 'Fetching and executing a script in one step runs unreviewed remote code.',
    limitation: 'Many installers use this pattern legitimately.',
  },
];

function secondsOf(ts) {
  const t = Date.parse(ts || '');
  return Number.isFinite(t) ? t / 1000 : null;
}

function alertFrom(rule, events, extra = {}) {
  const first = events[0];
  return {
    alert_id: `${rule.id}:${first.index + 1}`,
    rule_id: rule.id,
    title: rule.title,
    severity: rule.severity,
    attack_techniques: rule.attack,
    timestamp: first.timestamp,
    explanation: rule.explain,
    limitation: rule.limitation,
    event_refs: events.slice(0, 20).map(e => e.index + 1),
    event_count: events.length,
    evidence: first.raw.slice(0, 240),
    ...extra,
  };
}

/** Run every rule over decoded events. Pure and deterministic. */
export function evaluate(events) {
  const alerts = [];
  const byRule = new Map();
  for (const rule of RULES) {
    if (rule.sequence) continue;
    const hits = events.filter(e =>
      rule.match.test(e.message) || rule.match.test(e.raw)
    ).filter(e => !rule.program || rule.program.test(e.program) || rule.program.test(e.raw));
    if (!rule.frequency) {
      for (const e of hits) alerts.push(alertFrom(rule, [e]));
      byRule.set(rule.id, []);
      continue;
    }
    const groups = new Map();
    for (const e of hits) {
      const key = e.fields[rule.group] || '(unknown)';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(e);
    }
    const fired = [];
    for (const [key, list] of groups) {
      const { count, windowSeconds } = rule.frequency;
      let start = 0;
      for (let end = 0; end < list.length; end++) {
        const t = secondsOf(list[end].timestamp);
        while (start < end && t !== null && secondsOf(list[start].timestamp) !== null && t - secondsOf(list[start].timestamp) > windowSeconds) start++;
        if (end - start + 1 >= count) {
          const burst = list.slice(start, end + 1);
          const a = alertFrom(rule, burst, { group: { field: rule.group, value: key } });
          a.last_timestamp = burst[burst.length - 1].timestamp;
          alerts.push(a);
          fired.push({ key, lastIndex: burst[burst.length - 1].index });
          break;
        }
      }
    }
    byRule.set(rule.id, fired);
  }
  for (const rule of RULES.filter(r => r.sequence)) {
    const prior = byRule.get(rule.sequence.first) || [];
    for (const p of prior) {
      const next = events.find(e => e.index > p.lastIndex && rule.sequence.then.test(e.message) && (e.fields[rule.sequence.group] || '(unknown)') === p.key);
      if (next) alerts.push(alertFrom(rule, [next], { group: { field: rule.sequence.group, value: p.key } }));
    }
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  alerts.sort((a, b) => order[a.severity] - order[b.severity] || (a.timestamp || '').localeCompare(b.timestamp || '') || a.alert_id.localeCompare(b.alert_id));
  return alerts;
}

/** Convenience: decode text and return { events, alerts, summary }. */
export function analyzeLogText(text, options = {}) {
  const year = options.year || new Date().getUTCFullYear();
  const lines = String(text || '').split(/\r?\n/).slice(0, MAX_LINES);
  const events = [];
  lines.forEach((line, i) => {
    const decoded = decodeLine(line, i, year);
    if (decoded) events.push(decoded);
  });
  const alerts = evaluate(events);
  const summary = { lines: lines.length, decoded: events.length, alerts: alerts.length, by_severity: { critical: 0, high: 0, medium: 0, low: 0 } };
  for (const a of alerts) summary.by_severity[a.severity]++;
  return { engine_version: ENGINE_VERSION, events, alerts, summary };
}
