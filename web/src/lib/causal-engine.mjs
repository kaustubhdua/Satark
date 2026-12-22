// Browser port of firstlight_provenance.py and firstlight_prevention.py. It runs entirely in the page: imported
// events never leave the device. Every edge comes from an explicit field of one event; nothing is linked by timing
// alone. tests/causal-engine-parity.test.mjs checks this file against the Python engine on shared fixtures.

const EVENT_TYPES = new Set(['process_start', 'process_exit', 'file_create', 'file_write', 'file_read', 'file_delete',
  'file_rename', 'file_chmod', 'net_connect', 'alert']);
const FILE_CHANGES = new Set(['file_create', 'file_write', 'file_delete', 'file_rename', 'file_chmod']);
export const MAX_EVENTS = 200_000;

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'fish', 'cmd.exe', 'cmd', 'powershell.exe', 'powershell', 'pwsh',
  'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'python', 'python3',
  'python.exe', 'perl', 'ruby', 'node', 'osascript']);
const UNTRUSTED_ORIGINS = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'acrord32.exe', 'acrobat.exe',
  'chrome.exe', 'firefox.exe', 'msedge.exe', 'iexplore.exe', 'thunderbird', 'thunderbird.exe',
  'firefox', 'chrome', 'chromium', 'evince', 'libreoffice', 'soffice', 'soffice.bin', 'teams.exe']);
const PACKAGE_MANAGERS = new Set(['apt', 'apt-get', 'dpkg', 'yum', 'dnf', 'rpm', 'zypper', 'pacman', 'snapd', 'msiexec.exe',
  'trustedinstaller.exe', 'tiworker.exe', 'softwareupdate', 'installer', 'brew']);
const SYSTEM_ROOTS = new Set(['init', 'systemd', 'launchd', 'explorer.exe', 'services.exe', 'wininit.exe', 'svchost.exe', 'smss.exe']);
const CREDENTIAL_OWNERS = new Set(['ssh', 'ssh.exe', 'scp', 'sftp', 'ssh-agent', 'git', 'git.exe', 'git-remote-https', 'gpg', 'gpg-agent',
  'gpg2', 'aws', 'aws.exe', 'gcloud', 'az', 'kubectl']);
const INTERPRETERS = new Set(['sh', 'bash', 'dash', 'zsh', 'python', 'python3', 'python.exe', 'pythonw.exe', 'perl', 'ruby', 'node',
  'node.exe', 'powershell.exe', 'pwsh', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'osascript']);
// Same list as firstlight_endpoint_policy.PROTECTED_PROCESS_NAMES.
const PROTECTED_PROCESS_NAMES = new Set(['systemd', 'init', 'kthreadd', 'sshd', 'sshd-session', 'dbus-daemon', 'dbus-broker',
  'systemd-journald', 'systemd-logind', 'systemd-udevd', 'systemd-networkd', 'systemd-resolved', 'systemd-timesyncd',
  'NetworkManager', 'wpa_supplicant', 'agetty', 'login', 'polkitd', 'auditd', 'rsyslogd', 'containerd', 'dockerd', 'kubelet']);

export const PERSISTENCE = new RegExp(
  '(?:^|/)(?:etc/cron[^/]*/|var/spool/cron/|etc/systemd/system/|lib/systemd/system/|\\.config/systemd/user/|' +
  'etc/rc\\.local$|etc/init\\.d/|\\.config/autostart/|library/launchagents/|library/launchdaemons/|' +
  '\\.ssh/authorized_keys$|\\.bashrc$|\\.bash_profile$|\\.profile$|\\.zshrc$|etc/profile\\.d/|etc/ld\\.so\\.preload$)' +
  '|/start menu/programs/startup/|/currentversion/run(?:once)?(?:/|$)|/windows/system32/tasks/', 'i');
const TEMP_OR_DOWNLOAD = /(?:^|\/)(?:tmp|var\/tmp|dev\/shm|downloads|temp)\/|\/appdata\/local\/temp\/|\/windows\/temp\//i;
export const SENSITIVE = /(?:^|\/)\.ssh\/(?:id_[a-z0-9]+|known_hosts)$|(?:^|\/)\.aws\/credentials$|(?:^|\/)\.gnupg\/|\/(?:login data|cookies|key4\.db|logins\.json)$|(?:^|\/)etc\/shadow$|\/config\/sam$/i;
const BACKUP_DESTRUCTION = /vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete|bcdedit(?:\.exe)?\s+\/set\s+\S+\s+recoveryenabled\s+no|wmic\s+shadowcopy\s+delete|tmutil\s+delete/i;

const MASS_CHANGE_FILES = 20;
const MASS_CHANGE_SECONDS = 120;
const SENSITIVE_READS = 2;

const str = (value, limit) => String(value ?? '').slice(0, limit);
const isInt = value => Number.isInteger(value);

export function basename(path) {
  if (!path) return '';
  const parts = String(path).replace(/[\\/]+$/, '').split(/[\\/]/);
  return parts[parts.length - 1].toLowerCase();
}

export function normPath(path) {
  const text = String(path ?? '').trim();
  return /^[a-zA-Z]:[\\/]/.test(text) ? text.replace(/\\/g, '/').toLowerCase() : text;
}

function parseTime(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'string' || !value.trim()) return null;
  const match = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})$/i.exec(value.trim());
  if (!match) return null; // no ambiguous local times
  const zone = match[4].toUpperCase() === 'Z' ? 'Z' : match[4].length === 5 ? match[4].slice(0, 3) + ':' + match[4].slice(3) : match[4];
  const ms = Date.parse(`${match[1]}T${match[2]}${zone}`);
  if (!Number.isFinite(ms)) return null;
  // Same arithmetic as Python's datetime.timestamp(): whole microseconds divided once by a million.
  const micro = match[3] ? Number((match[3] + '000000').slice(0, 6)) : 0;
  return ((ms / 1000) * 1e6 + micro) / 1e6;
}

function ipv4Global(text) {
  const parts = text.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 240) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

export function isPublicAddress(text) {
  const value = String(text);
  const v4 = ipv4Global(value);
  if (v4 !== null) return v4;
  if (/^[0-9a-f:]+$/i.test(value) && value.includes(':')) {
    const lower = value.toLowerCase();
    if (lower === '::1' || lower === '::' || /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower) || lower.startsWith('2001:db8')) return false;
    return /^[23]/.test(lower);
  }
  return false;
}

function isoUtc(seconds) {
  let whole = Math.floor(seconds);
  let micro = Math.round((seconds - whole) * 1e6);
  if (micro >= 1e6) { whole += 1; micro -= 1e6; }
  const base = new Date(whole * 1000).toISOString().slice(0, 19);
  return base + (micro ? '.' + String(micro).padStart(6, '0') : '') + '+00:00';
}

export function normaliseEvent(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const kind = raw.type;
  const when = parseTime(raw.time);
  const id = String(raw.id ?? '').trim();
  if (!EVENT_TYPES.has(kind) || when === null || !id || id.length > 200) return null;
  const proc = raw.process && typeof raw.process === 'object' ? raw.process : {};
  const parent = raw.parent && typeof raw.parent === 'object' ? raw.parent : {};
  const file = raw.file && typeof raw.file === 'object' ? raw.file : {};
  const net = raw.net && typeof raw.net === 'object' ? raw.net : {};
  const alert = raw.alert && typeof raw.alert === 'object' ? raw.alert : {};
  const event = {
    id, type: kind, time: when, host: str(raw.host || 'local', 120),
    pid: isInt(proc.pid) && proc.pid >= 0 ? proc.pid : null,
    ppid: isInt(proc.ppid) && proc.ppid >= 0 ? proc.ppid : null,
    image: normPath(proc.image || '').slice(0, 1024), cmdline: str(proc.cmdline, 4096), user: str(proc.user, 200),
    parentImage: normPath(parent.image || '').slice(0, 1024),
    path: normPath(file.path || '').slice(0, 4096), newPath: normPath(file.new_path || '').slice(0, 4096), mode: str(file.mode, 16),
    peer: str(net.dst_ip || net.domain || '', 255),
    port: isInt(net.dst_port) && net.dst_port > 0 && net.dst_port < 65536 ? net.dst_port : null,
    rule: str(alert.rule, 200), severity: str(alert.severity, 20),
  };
  if ((FILE_CHANGES.has(kind) || kind === 'file_read') && !event.path) return null;
  if (kind === 'file_rename' && !event.newPath) return null;
  if (kind === 'net_connect' && !event.peer) return null;
  if (kind === 'process_start' && (event.pid === null || !event.image)) return null;
  return event;
}

const SYSMON = { 1: 'process_start', 5: 'process_exit', 3: 'net_connect', 11: 'file_create', 23: 'file_delete', 26: 'file_delete' };
const toInt = value => { const n = Number.parseInt(value, 10); return Number.isFinite(n) ? n : null; };

/** Sysmon-style records (EventID, UtcTime, ProcessId, Image, ...) to raw events. */
export function fromSysmon(records) {
  const out = [];
  records.forEach((rec, index) => {
    if (!rec || typeof rec !== 'object') return;
    const kind = SYSMON[rec.EventID];
    if (!kind) return;
    const utc = String(rec.UtcTime ?? '').trim();
    const when = utc ? utc.replace(' ', 'T') + (utc.endsWith('Z') || utc.includes('+') ? '' : 'Z') : null;
    out.push({ id: String(rec.RecordID || `sysmon-${index}`), type: kind, time: when, host: rec.Computer || 'local',
      process: { pid: toInt(rec.ProcessId), ppid: toInt(rec.ParentProcessId), image: rec.Image || '', cmdline: rec.CommandLine || '', user: rec.User || '' },
      parent: { image: rec.ParentImage || '' }, file: { path: rec.TargetFilename || '' },
      net: { dst_ip: rec.DestinationIp || '', dst_port: toInt(rec.DestinationPort), domain: rec.DestinationHostname || '' } });
  });
  return out;
}

const NATIVE_FILE = { file_added: 'file_create', file_modified: 'file_write', file_missing: 'file_delete' };

/** FIRSTLIGHT native sensor events (satark.native-event.v1) to raw events. */
export function fromNativeSensor(records, host = 'native') {
  const out = [];
  for (const rec of records) {
    if (!rec || typeof rec !== 'object' || rec.schema !== 'satark.native-event.v1') continue;
    const kind = rec.event_type;
    const details = rec.details && typeof rec.details === 'object' ? rec.details : {};
    const base = { id: String(rec.event_id ?? ''), time: rec.observed_at_unix, host: String(rec.host || host) };
    if (kind === 'process_start') {
      out.push({ ...base, type: 'process_start', process: { pid: details.pid, ppid: details.ppid, image: details.executable || details.process || '',
        cmdline: details.cmdline || '', user: String(details.uid ?? '') } });
      if (details.privilege_indicator) {
        out.push({ ...base, id: base.id + ':privilege', type: 'alert', process: { pid: details.pid },
          alert: { rule: 'Effective root for a non-root owner', severity: rec.severity || 'medium' } });
      }
    } else if (kind === 'process_end') {
      out.push({ ...base, type: 'process_exit', process: { pid: details.pid } });
    } else if (kind === 'network_connection') {
      out.push({ ...base, type: 'net_connect', process: { pid: details.pid, image: details.executable || '' },
        net: { dst_ip: details.remote_ip || '', dst_port: details.remote_port } });
    } else if (NATIVE_FILE[kind] && rec.path) {
      out.push({ ...base, type: NATIVE_FILE[kind], file: { path: rec.path } });
    }
  }
  return out;
}

/** Accept a JSON array, JSON lines, a native sensor journal or a Sysmon export; return raw events and the format. */
export function parseEventInput(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) return { events: [], format: 'empty' };
  let records;
  try {
    const value = JSON.parse(trimmed);
    records = Array.isArray(value) ? value : Array.isArray(value?.events) ? value.events : [value];
  } catch {
    records = [];
    for (const line of trimmed.split(/\r?\n/)) {
      if (!line.trim()) continue;
      try { records.push(JSON.parse(line)); } catch { /* skip lines that are not JSON */ }
    }
  }
  records = records.filter(r => r && typeof r === 'object' && !Array.isArray(r) && r.schema !== 'satark.journal-anchor.v1').slice(0, MAX_EVENTS);
  if (records.some(r => r.schema === 'satark.native-event.v1')) return { events: fromNativeSensor(records), format: 'FIRSTLIGHT native sensor' };
  if (records.some(r => 'EventID' in r)) return { events: fromSysmon(records), format: 'Sysmon' };
  return { events: records, format: 'SATARK events' };
}

function cmdlinePaths(cmdline) {
  const out = [];
  const re = /"([^"]+)"|'([^']+)'|(\S+)/g;
  let match;
  let index = 0;
  while ((match = re.exec(cmdline || '')) && index < 40) {
    if (index >= 1) out.push(match[1] ?? match[2] ?? match[3]);
    index += 1;
  }
  return out;
}

export function buildGraph(rawEvents) {
  const graph = { nodes: new Map(), edges: [], unattributed: [], rejected: 0 };
  const node = (key, attrs) => { if (!graph.nodes.has(key)) graph.nodes.set(key, { id: key, ...attrs }); return key; };
  const edge = (src, dst, relation, event) => graph.edges.push({ src, dst, relation, eventId: event.id, time: event.time });
  const events = [];
  let count = 0;
  for (const raw of rawEvents) {
    if (count++ >= MAX_EVENTS) break;
    const event = normaliseEvent(raw);
    if (event) events.push(event); else graph.rejected += 1;
  }
  events.sort((a, b) => a.time - b.time || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const live = new Map();
  const liveKey = (host, pid) => host + '\u0000' + pid;
  const processNode = (key, event, pid, image, cmdline, user, observed) => node(key, { kind: 'process', host: event.host, pid, image, cmdline, user,
    startObserved: observed, firstSeen: event.time });
  const processFor = event => {
    if (event.pid === null) return null;
    const key = liveKey(event.host, event.pid);
    let current = live.get(key);
    if (current && event.image && graph.nodes.get(current).image && graph.nodes.get(current).image !== event.image) current = null;
    if (!current) {
      current = processNode(`proc:${event.host}:${event.pid}:${event.id}`, event, event.pid, event.image, event.cmdline, event.user, false);
      live.set(key, current);
    }
    return current;
  };
  for (const event of events) {
    const kind = event.type;
    if (kind === 'process_start') {
      const proc = processNode(`proc:${event.host}:${event.pid}:${event.id}`, event, event.pid, event.image, event.cmdline, event.user, true);
      if (event.ppid !== null) {
        const parentKey = liveKey(event.host, event.ppid);
        let parent = live.get(parentKey);
        if (parent && event.parentImage && graph.nodes.get(parent).image && graph.nodes.get(parent).image !== event.parentImage) parent = null;
        if (!parent) {
          parent = processNode(`proc:${event.host}:${event.ppid}:parent-of-${event.id}`, event, event.ppid, event.parentImage, '', '', false);
          if (!live.has(parentKey)) live.set(parentKey, parent);
        }
        edge(parent, proc, 'spawned', event);
      }
      live.set(liveKey(event.host, event.pid), proc);
      const imageFile = node(`file:${event.host}:${event.image}`, { kind: 'file', host: event.host, path: event.image });
      edge(imageFile, proc, 'executed_as', event);
      if (INTERPRETERS.has(basename(event.image))) {
        for (const token of cmdlinePaths(event.cmdline)) {
          const key = `file:${event.host}:${normPath(token)}`;
          if (graph.nodes.has(key) && key !== imageFile) edge(key, proc, 'executed_as', event);
        }
      }
      continue;
    }
    const actor = processFor(event);
    if (kind === 'process_exit') {
      if (actor) live.delete(liveKey(event.host, event.pid));
      continue;
    }
    if (kind === 'alert') {
      const alertNode = node(`alert:${event.id}`, { kind: 'alert', rule: event.rule, severity: event.severity, time: event.time });
      const target = actor || (event.path ? node(`file:${event.host}:${event.path}`, { kind: 'file', host: event.host, path: event.path }) : null);
      if (target) edge(alertNode, target, 'alerted_on', event); else graph.unattributed.push(event);
      continue;
    }
    if (kind === 'net_connect') {
      const peer = node(`net:${event.peer}:${event.port ?? ''}`, { kind: 'network', peer: event.peer, port: event.port,
        public: isPublicAddress(event.peer) || !/^[\d.:a-f]+$/i.test(event.peer) });
      if (actor) edge(actor, peer, 'connected', event); else graph.unattributed.push(event);
      continue;
    }
    const target = node(`file:${event.host}:${event.path}`, { kind: 'file', host: event.host, path: event.path });
    if (!actor) { graph.unattributed.push(event); continue; }
    const relation = { file_create: 'wrote', file_write: 'wrote', file_read: 'read', file_delete: 'deleted', file_chmod: 'changed_permissions', file_rename: 'renamed' }[kind];
    edge(actor, target, relation, event);
    if (kind === 'file_rename') {
      const renamed = node(`file:${event.host}:${event.newPath}`, { kind: 'file', host: event.host, path: event.newPath });
      edge(actor, renamed, 'renamed_to', event);
    }
  }
  return graph;
}

// ---- analysis ------------------------------------------------------------------------------------------------------

const sortStrings = values => [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

function indexes(graph) {
  const parents = new Map();
  const kids = new Map();
  const out = new Map();
  for (const e of graph.edges) {
    if (e.relation === 'spawned') {
      parents.set(e.dst, e.src);
      if (!kids.has(e.src)) kids.set(e.src, []);
      kids.get(e.src).push(e.dst);
    }
    if (!out.has(e.src)) out.set(e.src, []);
    out.get(e.src).push(e);
  }
  return { parents, kids, out };
}

function lineage(node, parents) {
  const chain = [node];
  const seen = new Set([node]);
  while (parents.has(chain[chain.length - 1]) && !seen.has(parents.get(chain[chain.length - 1])) && chain.length < 64) {
    chain.push(parents.get(chain[chain.length - 1]));
    seen.add(chain[chain.length - 1]);
  }
  return chain;
}

function descendants(node, kids) {
  const out = new Set();
  const stack = [node];
  while (stack.length && out.size < 10_000) {
    for (const child of kids.get(stack.pop()) || []) {
      if (!out.has(child)) { out.add(child); stack.push(child); }
    }
  }
  return out;
}

function maxDistinctInWindow(changes, seconds) {
  const counts = new Map();
  let best = 0;
  let start = 0;
  for (const e of changes) {
    counts.set(e.dst, (counts.get(e.dst) || 0) + 1);
    while (e.time - changes[start].time > seconds) {
      const old = changes[start].dst;
      counts.set(old, counts.get(old) - 1);
      if (!counts.get(old)) counts.delete(old);
      start += 1;
    }
    best = Math.max(best, counts.size);
  }
  return best;
}

export function analyse(graph) {
  const { parents, kids, out } = indexes(graph);
  const nodes = graph.nodes;
  const name = n => basename(nodes.get(n).image || '') || 'pid ' + nodes.get(n).pid;
  const outOf = (n, relations) => (out.get(n) || []).filter(e => relations.has(e.relation));
  const processes = [...nodes.keys()].filter(k => nodes.get(k).kind === 'process');
  const findings = [];
  const finding = (code, title, strength, findingNodes, edges, explanation) => {
    findings.push({ code, title, strength, nodes: sortStrings(new Set(findingNodes)), evidence: sortStrings(new Set(edges.map(e => e.eventId))), explanation });
    return findings[findings.length - 1];
  };

  const untrusted = new Set();
  for (const proc of processes) {
    const names = lineage(proc, parents).map(name);
    if (names.slice(1).some(n => UNTRUSTED_ORIGINS.has(n))) untrusted.add(proc);
  }

  for (const e of graph.edges) {
    if (e.relation !== 'spawned') continue;
    const parent = name(e.src);
    const child = name(e.dst);
    if (UNTRUSTED_ORIGINS.has(parent) && SHELLS.has(child)) {
      finding('UNTRUSTED_ORIGIN_SHELL', `${parent} started ${child}`, 'medium', [e.src, e.dst], [e],
        `A document, mail or browser program (${parent}) started a command shell or script host (${child}). Genuine programs rarely do this; it is how malicious documents and drive-by downloads begin.`);
    }
  }

  const merged = new Map();
  const writes = new Map();
  for (const e of graph.edges) {
    if (e.relation === 'wrote') { if (!writes.has(e.dst)) writes.set(e.dst, []); writes.get(e.dst).push(e); }
  }
  for (const e of graph.edges) {
    if (e.relation !== 'executed_as' || !writes.has(e.src)) continue;
    for (const write of writes.get(e.src)) {
      if (write.time > e.time) continue;
      const writer = write.src;
      const networked = outOf(writer, new Set(['connected'])).filter(c => nodes.get(c.dst).public && c.time <= write.time);
      const path = nodes.get(e.src).path;
      const reasons = [];
      if (untrusted.has(writer) || UNTRUSTED_ORIGINS.has(name(writer))) reasons.push('the writer descends from a document, mail or browser program');
      if (networked.length) reasons.push('the writer connected to an outside address before writing it');
      if (TEMP_OR_DOWNLOAD.test(path)) reasons.push('it was written to a temporary or downloads folder');
      if (!reasons.length) continue;
      const key = `${writer}\u0000${e.src}`;
      const existing = merged.get(key);
      if (existing) {
        existing.nodes = sortStrings(new Set([...existing.nodes, e.dst]));
        existing.evidence = sortStrings(new Set([...existing.evidence, e.eventId]));
        continue;
      }
      merged.set(key, finding('WRITE_THEN_EXECUTE', `${name(writer)} wrote ${basename(path)}, which was then run`, 'high',
        [writer, e.src, e.dst], [write, e, ...networked],
        `${path} was created by ${name(writer)} and later started as a program; ${reasons.join('; ')}.`));
    }
  }

  for (const e of graph.edges) {
    if (!['wrote', 'renamed_to', 'changed_permissions'].includes(e.relation)) continue;
    const path = nodes.get(e.dst).path || '';
    const writer = name(e.src);
    if (!PERSISTENCE.test(path) || PACKAGE_MANAGERS.has(writer)) continue;
    if (lineage(e.src, parents).some(n => PACKAGE_MANAGERS.has(name(n)))) continue;
    finding('PERSISTENCE_WRITE', `${writer} changed a start-up location`, untrusted.has(e.src) ? 'high' : 'medium', [e.src, e.dst], [e],
      `${writer} changed ${path}, which makes a program run again at login, boot or on a schedule. Package managers do this during updates; other programs rarely need to.`);
  }

  const mass = new Map();
  for (const proc of processes) {
    const procName = name(proc);
    if (PACKAGE_MANAGERS.has(procName) || SYSTEM_ROOTS.has(procName)) continue;
    const tree = new Set([...descendants(proc, kids), proc]);
    const changes = [];
    for (const member of sortStrings(tree)) changes.push(...outOf(member, new Set(['wrote', 'deleted', 'renamed'])));
    changes.sort((a, b) => a.time - b.time || (a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0));
    const files = new Set(changes.map(c => c.dst));
    if (files.size < MASS_CHANGE_FILES) continue;
    if (maxDistinctInWindow(changes, MASS_CHANGE_SECONDS) >= MASS_CHANGE_FILES) {
      const renamed = new Set(changes.filter(c => c.relation === 'renamed').map(c => c.dst)).size;
      mass.set(proc, { files, changes, renamed });
    }
  }
  for (const [proc, { files, changes, renamed }] of mass) {
    if (mass.has(parents.get(proc))) continue;
    finding('MASS_FILE_CHANGE', `${name(proc)} changed ${files.size} files in under ${MASS_CHANGE_SECONDS} s`,
      renamed >= Math.floor(MASS_CHANGE_FILES / 2) ? 'high' : 'medium', [proc, ...files], changes.slice(0, 200),
      `One process tree changed ${files.size} files within ${MASS_CHANGE_SECONDS} seconds` + (renamed ? `, renaming ${renamed} of them to new names` : '') +
      '. Ransomware and wipers behave like this; so can sync and backup tools, so check the program.');
  }

  for (const proc of processes) {
    if (CREDENTIAL_OWNERS.has(name(proc))) continue;
    const reads = outOf(proc, new Set(['read'])).filter(e => SENSITIVE.test(nodes.get(e.dst).path));
    if (reads.length < SENSITIVE_READS) continue;
    const lastRead = Math.max(...reads.map(e => e.time));
    const sends = outOf(proc, new Set(['connected'])).filter(e => nodes.get(e.dst).public && e.time >= lastRead);
    if (sends.length) {
      finding('SENSITIVE_READ_THEN_SEND', `${name(proc)} read secrets then connected out`, 'high', [proc, ...[...reads, ...sends].map(e => e.dst)],
        [...reads, ...sends], `${name(proc)} read ${reads.length} credential or key files and then connected to ${nodes.get(sends[0].dst).peer}. This is the shape of credential theft.`);
    }
  }

  for (const proc of processes) {
    const cmd = nodes.get(proc).cmdline || '';
    if (BACKUP_DESTRUCTION.test(cmd)) {
      const spawn = graph.edges.find(e => e.dst === proc && e.relation === 'spawned');
      finding('RECOVERY_DESTRUCTION', `${name(proc)} deleted backups or recovery points`, 'high', [proc], spawn ? [spawn] : [],
        `The command line \`${cmd.slice(0, 160)}\` removes shadow copies, backups or recovery settings.`);
    }
  }

  for (const e of graph.edges) {
    if (e.relation !== 'alerted_on') continue;
    const alert = nodes.get(e.src);
    finding('ALERT', `Alert: ${alert.rule || 'unnamed'}`, ['high', 'critical'].includes(alert.severity) ? 'medium' : 'low', [e.src, e.dst], [e],
      'A detector raised an alert on this entity.');
  }

  const chains = buildChains(graph, findings, parents, kids, name);
  const notable = [];
  for (const event of graph.unattributed) {
    const path = event.path || '';
    if (path && (PERSISTENCE.test(path) || SENSITIVE.test(path))) {
      notable.push({ eventId: event.id, type: event.type, path, why: PERSISTENCE.test(path) ? 'start-up location' : 'credential or key file', time: isoUtc(event.time) });
    }
  }
  return { findings, chains, nodes: graph.nodes.size, edges: graph.edges.length, unattributedEvents: graph.unattributed.length,
    unattributedNotable: notable.slice(0, 200), rejectedEvents: graph.rejected };
}

function describe(graph, e) {
  const label = n => (n.kind === 'process' ? basename(n.image || '') + ` (pid ${n.pid})` : n.path || n.peer || n.rule || '');
  const verbs = { spawned: 'started', executed_as: 'was run as', wrote: 'wrote', read: 'read', deleted: 'deleted', renamed: 'renamed',
    renamed_to: 'renamed a file to', changed_permissions: 'changed permissions of', connected: 'connected to', alerted_on: 'alert raised on' };
  return `${label(graph.nodes.get(e.src))} ${verbs[e.relation] || e.relation} ${label(graph.nodes.get(e.dst))}`;
}

function buildChains(graph, findings, parents, kids, name) {
  const nodes = graph.nodes;
  const groups = new Map();
  for (const item of findings) {
    const procs = item.nodes.filter(n => nodes.get(n)?.kind === 'process');
    if (!procs.length) continue;
    const roots = new Set();
    for (const proc of procs) {
      const line = lineage(proc, parents);
      const trimmed = line.filter(n => !SYSTEM_ROOTS.has(name(n)));
      const pick = trimmed.length ? trimmed : line.slice(0, 1);
      roots.add(pick[pick.length - 1]);
    }
    const root = [...roots].sort((a, b) => nodes.get(a).firstSeen - nodes.get(b).firstSeen || (a < b ? -1 : a > b ? 1 : 0))[0];
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(item);
  }
  const chains = [];
  for (const [root, items] of groups) {
    const members = new Set([...descendants(root, kids), root]);
    const edges = graph.edges.filter(e => members.has(e.src) || members.has(e.dst));
    const affected = { filesChanged: new Set(), filesDeleted: new Set(), filesRead: new Set(), programsRun: new Set(), networkPeers: new Set(), startupLocations: new Set() };
    for (const e of edges) {
      if (!members.has(e.src)) {
        if (e.relation === 'executed_as') affected.programsRun.add(nodes.get(e.src).path);
        continue;
      }
      const dst = nodes.get(e.dst);
      if (['wrote', 'renamed', 'renamed_to', 'changed_permissions'].includes(e.relation)) {
        affected.filesChanged.add(dst.path);
        if (PERSISTENCE.test(dst.path)) affected.startupLocations.add(dst.path);
      } else if (e.relation === 'deleted') affected.filesDeleted.add(dst.path);
      else if (e.relation === 'read') affected.filesRead.add(dst.path);
      else if (e.relation === 'connected') affected.networkPeers.add(dst.peer + (dst.port ? `:${dst.port}` : ''));
    }
    const kinds = new Set(items.filter(i => i.code !== 'ALERT').map(i => i.code));
    const strong = items.filter(i => i.strength === 'high');
    let confidence;
    let reason;
    if (kinds.size >= 2 && strong.length) { confidence = 'high'; reason = `${kinds.size} different kinds of suspicious behaviour in one process tree, at least one strong`; }
    else if (strong.length || kinds.size >= 2) { confidence = 'medium'; reason = 'one strong sign, or two weaker kinds together'; }
    else { confidence = 'low'; reason = 'a single weaker sign'; }
    const timeline = [...edges].sort((a, b) => a.time - b.time || (a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0)).slice(0, 500)
      .map(e => ({ time: isoUtc(e.time), eventId: e.eventId, what: describe(graph, e) }));
    chains.push({ root, rootProgram: nodes.get(root).image || '', rootStartObserved: Boolean(nodes.get(root).startObserved),
      processes: sortStrings(members), findings: items, confidence, confidenceReason: reason,
      affected: Object.fromEntries(Object.entries(affected).map(([k, v]) => [k, sortStrings(v)])), timeline,
      evidence: sortStrings(new Set(items.flatMap(i => i.evidence))),
      note: 'The root is the earliest recorded non-system ancestor; earlier activity may not have been collected.' });
  }
  const order = { high: 0, medium: 1, low: 2 };
  return chains.map((c, i) => [c, i]).sort(([a, ia], [b, ib]) => order[a.confidence] - order[b.confidence] || b.findings.length - a.findings.length || ia - ib).map(([c]) => c);
}

export function reconstruct(rawEvents) {
  const graph = buildGraph(rawEvents);
  return { ...analyse(graph), graph };
}

// ---- prevention ----------------------------------------------------------------------------------------------------

const COST = { quarantine_file: 1.0, block_peer: 1.5, kill_process_tree: 2.0, deny_write_dir: 3.0, deny_execute_dir: 3.0, isolate_host: 50.0 };
const posixDirname = path => { const i = path.lastIndexOf('/'); return i < 0 ? '' : i === 0 ? '/' : path.slice(0, i); };

function subtree(graph, root) {
  const kids = new Map();
  for (const e of graph.edges) if (e.relation === 'spawned') { if (!kids.has(e.src)) kids.set(e.src, []); kids.get(e.src).push(e.dst); }
  const seen = new Set([root]);
  const stack = [root];
  while (stack.length) for (const child of kids.get(stack.pop()) || []) if (!seen.has(child)) { seen.add(child); stack.push(child); }
  return seen;
}

function candidates(graph, chain) {
  const nodes = graph.nodes;
  const procName = n => basename(nodes.get(n).image || '');
  const members = new Set(chain.processes);
  const targets = new Set(chain.findings.flatMap(f => f.evidence));
  const chainEdges = graph.edges.filter(e => targets.has(e.eventId));
  const out = [];
  for (const proc of sortStrings(members)) {
    const n = procName(proc);
    if (SYSTEM_ROOTS.has(n) || PROTECTED_PROCESS_NAMES.has(n) || PACKAGE_MANAGERS.has(n)) continue;
    const tree = subtree(graph, proc);
    const covers = new Set(chainEdges.filter(e => tree.has(e.src) || tree.has(e.dst)).map(e => e.eventId));
    if (covers.size) out.push({ kind: 'kill_process_tree', action: 'native.kill_process', target: proc, program: nodes.get(proc).image, pid: nodes.get(proc).pid,
      covers, cost: COST.kill_process_tree + 0.25 * (tree.size - 1), sideEffects: `stops ${tree.size} process(es); unsaved work in them is lost`,
      requires: 'the process is still running; the daemon checks its start time so a reused PID is never hit', durable: false });
  }
  const droppedAny = new Set(graph.edges.filter(e => (e.relation === 'wrote' || e.relation === 'renamed_to') && members.has(e.src)).map(e => e.dst));
  const persistenceFiles = new Set(chain.findings.filter(f => f.code === 'PERSISTENCE_WRITE').flatMap(f => f.nodes).filter(n => nodes.get(n)?.kind === 'file'));
  for (const e of chainEdges) {
    if (e.relation !== 'executed_as' || !droppedAny.has(e.src)) continue;
    const covers = new Set(chainEdges.filter(c => c.src === e.src || c.dst === e.src || (c.relation === 'executed_as' && c.src === e.src)).map(c => c.eventId));
    for (const c of chainEdges) if (c.src === e.dst) covers.add(c.eventId);
    for (const c of chainEdges) if (persistenceFiles.has(c.dst)) covers.delete(c.eventId);
    out.push({ kind: 'quarantine_file', action: 'native.quarantine_file', target: nodes.get(e.src).path, origin: 'dropped_program', covers, cost: COST.quarantine_file,
      sideEffects: 'the file is moved to a root-only quarantine; it can be restored', requires: "the file's current SHA-256, so a different file at that path is never moved" });
  }
  for (const f of chain.findings) {
    if (f.code !== 'PERSISTENCE_WRITE') continue;
    for (const n of f.nodes) {
      if (nodes.get(n)?.kind !== 'file' || !droppedAny.has(n)) continue;
      const writers = sortStrings(new Set(chainEdges.filter(e => e.dst === n).map(e => procName(e.src))));
      out.push({ kind: 'quarantine_file', action: 'native.quarantine_file', target: nodes.get(n).path, origin: 'startup_entry', programs: writers,
        covers: new Set(chainEdges.filter(e => e.dst === n).map(e => e.eventId)), cost: COST.quarantine_file,
        sideEffects: 'the start-up entry is moved to a root-only quarantine; it can be restored', requires: "the file's current SHA-256, so a different file at that path is never moved" });
    }
  }
  for (const e of chainEdges) {
    const peer = nodes.get(e.dst);
    if (e.relation === 'connected' && peer?.public) {
      out.push({ kind: 'block_peer', action: 'native.block_ip', target: peer.peer, covers: new Set(chainEdges.filter(c => c.dst === e.dst).map(c => c.eventId)),
        cost: COST.block_peer, sideEffects: `no program on this host can reach ${peer.peer}`, requires: 'an IP address (a domain must be resolved and reviewed first)' });
    }
  }
  const byDir = new Map();
  const addDir = (kind, dir, id) => { const key = kind + '\u0000' + dir; if (!byDir.has(key)) byDir.set(key, { kind, dir, covers: new Set() }); byDir.get(key).covers.add(id); };
  for (const e of chainEdges) {
    if (['wrote', 'renamed_to', 'deleted', 'changed_permissions'].includes(e.relation)) addDir('deny_write_dir', posixDirname(nodes.get(e.dst).path), e.eventId);
    if (e.relation === 'executed_as') addDir('deny_execute_dir', posixDirname(nodes.get(e.src).path), e.eventId);
  }
  for (const { kind, dir, covers } of byDir.values()) {
    if (dir === '' || dir === '/') continue;
    const programs = sortStrings(new Set(chainEdges.filter(e => covers.has(e.eventId) && nodes.get(e.src)?.kind === 'process').map(e => procName(e.src))));
    out.push({ kind, action: 'rule_proposal', target: dir, programs, covers, cost: COST[kind],
      sideEffects: (kind === 'deny_write_dir' ? 'these programs can no longer write in ' : 'nothing can be started from ') + dir,
      requires: 'a person approves the rule; it is enforced only where the host supports it' });
  }
  out.push({ kind: 'isolate_host', action: 'rule_proposal', target: chain.root || '', covers: new Set(targets), cost: COST.isolate_host,
    sideEffects: 'the whole machine loses network access except to SATARK', requires: 'a person approves it; use only when nothing narrower is enough' });
  return { options: out, targets };
}

function greedy(options, universe, chosen) {
  const uncovered = new Set(universe);
  for (const o of chosen) for (const id of o.covers) uncovered.delete(id);
  while (uncovered.size) {
    let best = null;
    let bestKey = null;
    for (const o of options) {
      const gain = [...o.covers].filter(id => uncovered.has(id)).length;
      if (!gain) continue;
      const key = [o.cost / gain, o.cost];
      if (!best || key[0] < bestKey[0] || (key[0] === bestKey[0] && key[1] < bestKey[1])) { best = o; bestKey = key; }
    }
    if (!best) break;
    chosen.push(best);
    for (const id of best.covers) uncovered.delete(id);
  }
  return uncovered;
}

export function planPrevention(graph, chain) {
  const { options, targets } = candidates(graph, chain);
  const lasting = new Set(chain.findings.filter(f => f.code === 'WRITE_THEN_EXECUTE' || f.code === 'PERSISTENCE_WRITE').flatMap(f => f.evidence));
  const chosen = [];
  const uncovered = greedy(options.filter(o => o.durable !== false), lasting, chosen);
  for (const id of greedy(options, targets, chosen)) uncovered.add(id);
  for (const option of [...chosen].reverse()) {
    const others = chosen.filter(o => o !== option);
    const rest = new Set(others.flatMap(o => [...o.covers]));
    const restLasting = new Set(others.filter(o => o.durable !== false).flatMap(o => [...o.covers]));
    const coversTargets = [...option.covers].filter(id => targets.has(id));
    const coversLasting = [...option.covers].filter(id => lasting.has(id));
    if (coversTargets.every(id => rest.has(id)) && coversLasting.every(id => restLasting.has(id))) chosen.splice(chosen.indexOf(option), 1);
  }
  const plain = o => ({ ...o, covers: sortStrings(o.covers) });
  return { chosen: chosen.map(plain), alternatives: options.filter(o => !chosen.includes(o)).map(plain), uncovered: sortStrings(uncovered),
    totalCost: Math.round(chosen.reduce((sum, o) => sum + o.cost, 0) * 100) / 100,
    note: 'Proposals only. Endpoint actions run through the approval-gated root daemon; rule proposals wait for a person to approve them.' };
}

export function ruleProposals(prevention) {
  const rules = [];
  for (const o of prevention.chosen) {
    if (o.kind === 'deny_write_dir' || o.kind === 'deny_execute_dir') rules.push({ kind: o.kind, path_prefix: o.target.replace(/\/+$/, '') + '/', programs: o.programs || [], why: o.sideEffects });
    else if (o.kind === 'quarantine_file' && o.origin === 'startup_entry') rules.push({ kind: 'deny_write_dir', path_prefix: posixDirname(o.target).replace(/\/+$/, '') + '/', programs: o.programs || [], why: 'the attack added a start-up entry here' });
    else if (o.kind === 'quarantine_file') rules.push({ kind: 'deny_execute_file', path: o.target, why: 'program dropped and run during the attack' });
    else if (o.kind === 'block_peer') rules.push({ kind: 'block_peer', peer: o.target, why: 'contacted during the attack' });
  }
  return rules;
}

/** Everything the page shows, for the analysed input. */
export function investigate(rawEvents) {
  const result = reconstruct(rawEvents);
  const prevention = result.chains.map(chain => {
    const plan = planPrevention(result.graph, chain);
    return { plan, rules: ruleProposals(plan) };
  });
  const { graph, ...rest } = result;
  return { ...rest, prevention, graphSize: { nodes: graph.nodes.size, edges: graph.edges.length } };
}
