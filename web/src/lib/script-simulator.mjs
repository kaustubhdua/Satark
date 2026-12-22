// Browser port of firstlight_simulator.py: predicts what a shell script would do WITHOUT running it. File effects are
// applied to placeholder entries in an in-memory model; nothing runs and nothing touches disk. Lines it cannot model
// are listed as not simulated. tests/script-simulator-parity.test.mjs checks it against the Python simulator.

export const MAX_SCRIPT_CHARS = 256 * 1024;
const MAX_LISTING = 50_000;
export const LABEL = 'SIMULATED: nothing was run. Consequences are predicted from the script text against placeholder files.';
const DEFAULT_MODE = 0o644;

const PERSISTENCE = new RegExp(
  '^/etc/cron|^/var/spool/cron/|/etc/systemd/system/|/lib/systemd/system/|/\\.config/systemd/user/|^/etc/rc\\.local$|' +
  '^/etc/init\\.d/|/\\.config/autostart/|/library/launch(?:agents|daemons)/|/\\.ssh/authorized_keys$|/\\.(?:bashrc|bash_profile|' +
  'profile|zshrc)$|^/etc/profile\\.d/|^/etc/ld\\.so\\.preload$|^/etc/sudoers', 'i');
const SYSTEM_PATH = /^\/(?:etc|usr|bin|sbin|lib|lib64|boot|opt|var|root|sys|proc|dev)(?:\/|$)/;
const SENSITIVE = /\/\.ssh\/|\/\.aws\/|\/\.gnupg\/|^\/etc\/shadow$|\/\.config\/(?:google-chrome|chromium)\/|\/\.mozilla\//;
const BLOCK_DEVICE = /^\/dev\/(?:sd[a-z]|nvme\d|hd[a-z]|mmcblk\d|disk\d)/;
const REMOTE_CODE = /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|--decode)\b.*\|\s*(?:ba)?sh\b|\beval\b/;

const byCodePoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** posixpath.normpath */
export function normpath(path) {
  if (!path) return '.';
  const initial = path.startsWith('/') ? (path.startsWith('//') && !path.startsWith('///') ? 2 : 1) : 0;
  const out = [];
  for (const part of path.split('/')) {
    if (!part || part === '.') continue;
    if (part !== '..' || (!initial && !out.length) || (out.length && out[out.length - 1] === '..')) out.push(part);
    else if (out.length) out.pop();
  }
  const joined = '/'.repeat(initial) + out.join('/');
  return joined || '.';
}

const basename = path => path.slice(path.lastIndexOf('/') + 1);

/** fnmatch.fnmatchcase: shell-style wildcards, with no special meaning for '/'. */
export function fnmatchcase(name, pattern) {
  let re = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '*') re += '.*';
    else if (ch === '?') re += '.';
    else if (ch === '[') {
      let j = i + 1;
      if (j < pattern.length && pattern[j] === '!') j += 1;
      if (j < pattern.length && pattern[j] === ']') j += 1;
      while (j < pattern.length && pattern[j] !== ']') j += 1;
      if (j >= pattern.length) re += '\\[';
      else {
        let stuff = pattern.slice(i + 1, j).replace(/\\/g, '\\\\');
        i = j;
        if (stuff.startsWith('!')) stuff = '^' + stuff.slice(1);
        else if (stuff.startsWith('^')) stuff = '\\' + stuff;
        re += '[' + stuff + ']';
      }
    } else re += ch.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
  }
  return new RegExp('^(?:' + re + ')$', 's').test(name);
}

/** shlex.split in POSIX mode (no comments). Throws on an unclosed quote. */
export function shlexSplit(text) {
  const words = [];
  let word = null;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') { if (word !== null) { words.push(word); word = null; } i += 1; continue; }
    if (word === null) word = '';
    if (ch === "'") {
      const end = text.indexOf("'", i + 1);
      if (end < 0) throw new Error('No closing quotation');
      word += text.slice(i + 1, end);
      i = end + 1;
    } else if (ch === '"') {
      i += 1;
      for (;;) {
        if (i >= text.length) throw new Error('No closing quotation');
        const c = text[i];
        if (c === '"') { i += 1; break; }
        if (c === '\\' && i + 1 < text.length && (text[i + 1] === '"' || text[i + 1] === '\\')) { word += text[i + 1]; i += 2; continue; }
        word += c;
        i += 1;
      }
    } else if (ch === '\\') {
      if (i + 1 >= text.length) throw new Error('No escaped character');
      word += text[i + 1];
      i += 2;
    } else { word += ch; i += 1; }
  }
  if (word !== null) words.push(word);
  return words;
}

function splitCommands(script) {
  const out = [];
  const joined = script.replace(/\\\n/g, ' ');
  joined.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/).forEach((line, index) => {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith('#')) return;
    for (const part of stripped.split(/\s*(?:;|&&|\|\|)\s*/)) if (part.trim()) out.push([index + 1, part.trim()]);
  });
  return out;
}

class Sandbox {
  constructor(listing, home) {
    this.home = home.replace(/\/+$/, '') || '/root';
    this.entries = new Map();
    let count = 0;
    for (const path of listing) {
      if (count++ >= MAX_LISTING) break;
      this.touch(this.norm(path));
    }
  }

  norm(path) {
    let text = String(path).trim().replace(/^['"]+|['"]+$/g, '').replace(/\\/g, '/');
    if (/^[A-Za-z]:\//.test(text)) text = '/' + text.slice(3);
    if (text === '~' || text.startsWith('~/')) text = this.home + text.slice(1);
    text = text.split('$HOME').join(this.home).split('${HOME}').join(this.home);
    return normpath(text.startsWith('/') ? text : this.home + '/' + text);
  }

  isDir(path) {
    const prefix = path.replace(/\/+$/, '') + '/';
    for (const key of this.entries.keys()) if (key.startsWith(prefix)) return true;
    return false;
  }

  touch(path) { if (!this.entries.has(path) && !this.isDir(path)) this.entries.set(path, DEFAULT_MODE); }

  files() { return new Map(this.entries); }

  expand(pattern) {
    const norm = this.norm(pattern);
    if (!/[*?[]/.test(norm)) return [norm];
    const matches = [...this.entries.keys()].filter(path => fnmatchcase(path, norm) || fnmatchcase(path, norm.replace(/\/+$/, '') + '/*'));
    return matches.length ? matches.sort(byCodePoint) : [norm];
  }

  remove(path, recursive) {
    if (this.entries.has(path)) { this.entries.delete(path); return [path]; }
    if (recursive && (this.isDir(path) || path === '/')) {
      const prefix = path === '/' ? '/' : path.replace(/\/+$/, '') + '/';
      const gone = [...this.entries.keys()].filter(key => key.startsWith(prefix)).sort(byCodePoint);
      for (const key of gone) this.entries.delete(key);
      return gone;
    }
    return [];
  }

  write(path) { this.touch(path); }

  move(src, dst) {
    if (!this.entries.has(src) && !this.isDir(src)) this.touch(src);
    let target = dst;
    if (this.isDir(target)) target = target.replace(/\/+$/, '') + '/' + basename(src);
    if (this.entries.has(src)) { const mode = this.entries.get(src); this.entries.delete(src); this.entries.set(target, mode); return; }
    const prefix = src.replace(/\/+$/, '') + '/';
    for (const key of [...this.entries.keys()].filter(k => k.startsWith(prefix)).sort(byCodePoint)) {
      const mode = this.entries.get(key);
      this.entries.delete(key);
      this.entries.set(target.replace(/\/+$/, '') + '/' + key.slice(prefix.length), mode);
    }
  }

  chmod(path, mode) {
    this.touch(path);
    if (!this.entries.has(path)) return;
    if (/^[0-7]{3,4}$/.test(mode)) this.entries.set(path, Number.parseInt(mode, 8) & 0o777);
    else if (mode.includes('+x')) this.entries.set(path, this.entries.get(path) | 0o111);
  }
}

function simulateCommand(box, command, asRoot) {
  const step = { command: command.slice(0, 300), effect: 'unknown' };
  if (REMOTE_CODE.test(command)) {
    Object.assign(step, { effect: 'runs downloaded or hidden code', runs_remote_code: true, network: command.includes('curl') || command.includes('wget'),
      why: 'code that is not in this script would run; its effects cannot be predicted' });
    return step;
  }
  const redirect = /(>>?)\s*([^\s;&|]+)\s*$/.exec(command);
  let words;
  try {
    words = shlexSplit(redirect ? command.replace(/\s*\d?>>?\s*[^\s;&|]+\s*$/, '') : command);
  } catch {
    return step;
  }
  if (!words.length) return step;
  let sudo = false;
  while (words.length && ['sudo', 'doas', 'nohup', 'exec', 'env', 'command', 'builtin'].includes(words[0])) {
    sudo = sudo || words[0] === 'sudo' || words[0] === 'doas';
    words = words.slice(1);
  }
  if (!words.length) return step;
  const program = basename(words[0]);
  const args = words.slice(1);
  const flags = args.filter(a => a.startsWith('-') && !a.startsWith('--')).map(a => a.replace(/^-+/, '')).join('');
  const paths = args.filter(a => !a.startsWith('-'));
  const admin = targets => sudo || asRoot || targets.some(t => SYSTEM_PATH.test(t));
  const mark = targets => {
    const hits = targets.filter(t => PERSISTENCE.test(t));
    if (hits.length) step.persistence = hits;
    if (admin(targets)) step.needs_admin = true;
  };

  if ((redirect && ['echo', 'printf', 'cat', 'tee'].includes(program)) || (program === 'tee' && paths.length)) {
    const targets = redirect ? [box.norm(redirect[2])] : paths.map(p => box.norm(p));
    for (const target of targets) box.write(target);
    step.effect = 'writes ' + targets.join(', ');
    mark(targets);
    return step;
  }
  if (program === 'rm') {
    const recursive = flags.toLowerCase().includes('r');
    const targets = paths.flatMap(p => box.expand(p));
    const gone = targets.flatMap(t => box.remove(t, recursive));
    Object.assign(step, { effect: `deletes ${gone.length} file(s)`, deleted: gone });
    if (recursive && (gone.length >= 20 || targets.some(t => t === '/' || t === box.home || (SYSTEM_PATH.test(t) && (t.match(/\//g) || []).length <= 2)))) {
      Object.assign(step, { destructive: true, why: 'recursive delete of a large or top-level folder' });
    }
    mark(targets);
    return step;
  }
  if (program === 'find' && (args.includes('-delete') || (args.includes('-exec') && args.includes('rm')))) {
    const root = paths.length ? box.norm(paths[0]) : box.home;
    const gone = box.remove(root, true);
    Object.assign(step, { effect: `deletes up to ${gone.length} file(s) under ${root}`, destructive: gone.length >= 20, why: gone.length >= 20 ? 'bulk delete with find' : '' });
    mark([root]);
    return step;
  }
  if ((program === 'mv' || program === 'cp') && paths.length >= 2) {
    const sources = paths.slice(0, -1).flatMap(p => box.expand(p));
    const dest = box.norm(paths[paths.length - 1]);
    for (const src of sources) {
      if (program === 'mv') box.move(src, dest);
      else box.write(box.isDir(dest) ? dest.replace(/\/+$/, '') + '/' + basename(src) : dest);
    }
    step.effect = `${program === 'mv' ? 'moves' : 'copies'} ${sources.length} item(s) to ${dest}`;
    mark([dest, ...sources]);
    return step;
  }
  if (['chmod', 'chown', 'chattr', 'setfacl'].includes(program) && paths.length >= 2) {
    const mode = paths[0];
    const targets = paths.slice(1).flatMap(p => box.expand(p));
    if (program === 'chmod') for (const target of targets) box.chmod(target, mode);
    step.effect = `changes permissions or owner of ${targets.length} item(s)`;
    if (program === 'chmod' && (mode.endsWith('777') || mode.includes('s') || mode.startsWith('4') || mode.startsWith('2'))) {
      step.why = 'makes files world-writable or set-id';
      step.needs_admin = true;
    }
    mark(targets);
    return step;
  }
  if (['dd', 'mkfs', 'shred', 'wipefs', 'fdisk', 'parted'].includes(program) || program.startsWith('mkfs.')) {
    const devices = [...args.filter(a => a.startsWith('of=')).map(a => a.split('=').slice(1).join('=')), ...paths.filter(p => p.startsWith('/dev/'))];
    Object.assign(step, { effect: 'writes raw data to a disk or wipes data',
      destructive: (devices.length > 0 && devices.some(d => BLOCK_DEVICE.test(d))) || program === 'shred' || program === 'wipefs' || program.startsWith('mkfs'),
      needs_admin: true, why: 'can make a disk or files unrecoverable' });
    return step;
  }
  if (program === 'crontab') {
    const target = '/var/spool/cron/' + (sudo || asRoot ? 'root' : basename(box.home));
    if (args.includes('-r')) step.effect = 'removes the scheduled tasks list';
    else { box.write(target); Object.assign(step, { effect: 'installs scheduled tasks', persistence: [target] }); }
    return step;
  }
  if (['systemctl', 'launchctl', 'update-rc.d', 'chkconfig', 'schtasks', 'reg'].includes(program)) {
    const verb = (args.find(a => !a.startsWith('-')) || '').toLowerCase();
    const joined = args.join(' ');
    if (['enable', 'load', 'bootstrap', 'defaults', '/create', 'add'].includes(verb) || (program === 'schtasks' && args.map(a => a.toLowerCase()).includes('/create'))) {
      Object.assign(step, { effect: `${program} ${verb}: makes something start automatically`, persistence: [`${program}:${joined.slice(0, 120)}`], needs_admin: program !== 'launchctl' });
    } else if (['stop', 'disable', 'mask', 'unload'].includes(verb)) {
      Object.assign(step, { effect: `${program} ${verb}: stops or disables a service`, needs_admin: true,
        destructive: ['firewall', 'auditd', 'apparmor', 'selinux', 'defender', 'satark'].some(s => joined.includes(s)),
        why: ['firewall', 'auditd', 'apparmor', 'defender', 'satark'].some(s => joined.includes(s)) ? 'turns off a protection' : '' });
    } else step.effect = `${program} ${verb}`;
    return step;
  }
  if (['useradd', 'adduser', 'usermod', 'passwd', 'chpasswd', 'visudo'].includes(program)) {
    Object.assign(step, { effect: 'changes user accounts or passwords', needs_admin: true, persistence: [`account:${args.join(' ').slice(0, 80)}`] });
    return step;
  }
  if (['iptables', 'nft', 'ufw', 'firewall-cmd', 'netsh'].includes(program)) {
    Object.assign(step, { effect: 'changes firewall rules', needs_admin: true,
      destructive: /(?:^|\s)(?:-F|--flush|flush|disable|stop|reset)(?:\s|$)/.test(args.join(' ')), why: 'may remove network protection' });
    return step;
  }
  if (['curl', 'wget', 'scp', 'rsync', 'nc', 'ncat', 'ftp'].includes(program)) {
    const outputs = args.slice(0, -1).flatMap((a, i) => (['-o', '-O', '--output'].includes(a) ? [args[i + 1]] : []));
    for (const target of outputs) box.write(box.norm(target));
    Object.assign(step, { effect: 'transfers data over the network' + (outputs.length ? ` to ${outputs.join(', ')}` : ''), network: true, why: 'uploads or downloads data' });
    return step;
  }
  if (['kill', 'pkill', 'killall'].includes(program)) {
    Object.assign(step, { effect: 'stops processes', needs_admin: sudo || asRoot });
    return step;
  }
  if ((program === 'history' && args.includes('-c')) || (program === 'unset' && args.includes('HISTFILE'))) {
    Object.assign(step, { effect: 'erases shell history', destructive: true, why: 'removes evidence' });
    return step;
  }
  if (['echo', 'printf', 'cd', 'ls', 'pwd', 'true', 'sleep', 'test', '[', 'export', 'set', 'mkdir', 'touch', 'cat'].includes(program)) {
    if (program === 'mkdir' || program === 'touch') {
      for (const target of paths) box.write(box.norm(target) + (program === 'mkdir' ? '/.keep' : ''));
      mark(paths.map(p => box.norm(p)));
    }
    step.effect = program === 'touch' ? 'creates empty files' : 'harmless or local';
    return step;
  }
  return step;
}

function containment(steps, persistence, deleted) {
  const advice = [];
  if (steps.some(s => s.runs_remote_code)) advice.push('Do not run it: it executes code fetched or decoded at run time. Inspect that code first, in a throwaway VM.');
  if (steps.some(s => s.destructive)) advice.push('Take a File Guard snapshot (or a backup) of the affected folders before running anything.');
  if (persistence.length) advice.push('If it was already run, remove these start-up entries: ' + persistence.slice(0, 8).join(', '));
  if (steps.some(s => s.needs_admin)) advice.push('Run it without administrator rights if it is meant to work without them; refuse sudo for unknown scripts.');
  if (steps.some(s => s.network)) advice.push('Review every address it contacts; block the ones you do not recognise.');
  if (deleted.length >= 20) advice.push(`It would delete ${deleted.length} files in the mirrored folders.`);
  return advice.length ? advice : ["No containment needed for what could be simulated; lines marked 'not simulated' still need a look."];
}

const brief = step => ({ line: step.line, command: step.command.slice(0, 200), why: step.why || '' });

/** Predict what running `script` would do. `listing` is a list of real paths (names only) to mirror. */
export function simulate(script, { listing = [], home = '/home/user', asRoot = false } = {}) {
  if (script.length > MAX_SCRIPT_CHARS) throw new Error('The script is larger than 256 KB; simulate a smaller part.');
  const box = new Sandbox(listing, home);
  const before = box.files();
  const steps = [];
  const notSimulated = [];
  for (const [line, command] of splitCommands(script)) {
    const step = simulateCommand(box, command, asRoot);
    step.line = line;
    if (step.effect === 'unknown') notSimulated.push({ line, command: command.slice(0, 300) });
    steps.push(step);
  }
  const after = box.files();
  const deleted = [...before.keys()].filter(p => !after.has(p)).sort(byCodePoint);
  const created = [...after.keys()].filter(p => !before.has(p)).sort(byCodePoint);
  const permission = [...after.keys()].filter(p => before.has(p) && after.get(p) !== before.get(p)).sort(byCodePoint);
  const persistence = [...new Set(steps.flatMap(s => s.persistence || []))].sort(byCodePoint);
  const privileged = steps.filter(s => s.needs_admin);
  const destructive = steps.filter(s => s.destructive);
  const network = steps.filter(s => s.network);
  const risk = destructive.length || persistence.length || steps.some(s => s.runs_remote_code) ? 'high'
    : privileged.length || network.length || permission.length ? 'medium' : 'low';
  return {
    label: LABEL, risk,
    affected: { deleted, created, permissions_changed: permission,
      sensitive: [...new Set([...deleted, ...created, ...permission].filter(p => SENSITIVE.test(p)))].sort(byCodePoint) },
    persistence, needs_admin: privileged.map(brief), destructive: destructive.map(brief), network: network.map(brief),
    containment: containment(steps, persistence, deleted), steps, not_simulated: notSimulated,
  };
}
