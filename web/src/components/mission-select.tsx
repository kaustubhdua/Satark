'use client';

import { useRef, type KeyboardEvent } from 'react';
import { RULES } from '../lib/detection-engine.mjs';
import {
  ScanSearch, ShieldCheck, ScanLine, FileText, Image as ImageIcon, Film, FolderKanban, Terminal,
  BookOpen, Fingerprint, Radar, SearchCheck, Eye, Download, Activity,
} from './icons';

type Cartridge = {
  level: string;
  title: string;
  text: string;
  href: string;
  tag: string;
  Icon: typeof ScanSearch;
  external?: boolean;
};

const WORLDS: Array<{ id: string; name: string; blurb: string; items: Cartridge[] }> = [
  {
    id: 'check', name: 'WORLD 1 · CHECK', blurb: 'Quick checks that run in your browser.',
    items: [
      { level: '01', title: 'Message or link triage', text: 'Paste suspicious text or a URL and see the signals behind the score.', href: '/investigate', tag: 'In-browser', Icon: ScanSearch },
      { level: '02', title: 'URL inspector', text: 'Break a link into scheme, host and path. It is never opened for you.', href: '/url', tag: 'In-browser', Icon: Radar },
      { level: '03', title: 'QR decoder', text: 'Read a QR code as text before your phone acts on it.', href: '/qr', tag: 'In-browser', Icon: ScanLine },
      { level: '04', title: 'Document review', text: 'Extract PDF or text locally, including scanned pages, and flag pressure cues.', href: '/pdf-review', tag: 'In-browser', Icon: FileText },
      { level: '05', title: 'Image inspector', text: 'Read metadata markers and fingerprint a picture with SHA-256.', href: '/image-review', tag: 'In-browser', Icon: ImageIcon },
      { level: '06', title: 'Video frame sampler', text: 'Pull up to six frames from a clip. No deepfake verdicts.', href: '/media-review', tag: 'In-browser', Icon: Film },
    ],
  },
  {
    id: 'command', name: 'WORLD 2 · COMMAND', blurb: 'Run a real investigation with sealed evidence.',
    items: [
      { level: '07', title: 'FIRSTLIGHT', text: 'Import evidence, reconstruct the timeline and verify findings. You approve every move.', href: '/firstlight', tag: 'Workspace', Icon: ShieldCheck },
      { level: '08', title: 'Cases', text: 'Keep cases, notes and evidence in a hash-chained audit trail.', href: '/cases', tag: 'Workspace', Icon: FolderKanban },
      { level: '09', title: 'Reports', text: 'Seal report snapshots and export them with a verifiable digest.', href: '/reports', tag: 'Workspace', Icon: Fingerprint },
      { level: '10', title: 'Endpoint sensor', text: `Paste Linux auth logs. ${RULES.length} built-in rules flag brute force, root logins and persistence.`, href: '/native-sensor', tag: 'In-browser', Icon: Terminal },
      { level: '11', title: 'Capability map', text: 'See what each tool can prove, what it cannot, and which models back it.', href: '/tools', tag: 'Status', Icon: Activity },
    ],
  },
  {
    id: 'train', name: 'WORLD 3 · TRAIN', blurb: 'Build the instinct that stops scams.',
    items: [
      { level: '12', title: 'Academy', text: 'Short lessons on urgency, impersonation and payment pressure.', href: '/learn', tag: 'Learn', Icon: BookOpen },
      { level: '13', title: 'Scam challenge', text: 'Spot the red flags in realistic examples and see why each choice scores.', href: '/challenge', tag: 'Play', Icon: SearchCheck },
      { level: '14', title: 'Classroom', text: 'Run the exercises with a group, with facilitator notes.', href: '/classroom', tag: 'Learn', Icon: Eye },
    ],
  },
  {
    id: 'mobile', name: 'WORLD 4 · FILE GUARD', blurb: 'Check any file before opening it, on desktop or phone.',
    items: [
      { level: '15', title: 'File Guard', text: 'Hash a file, expose a fake extension and flag auto-run tricks. Nothing is uploaded or opened.', href: '/file-guard', tag: 'In-browser', Icon: ShieldCheck },
      { level: '16', title: 'File Guard for Android', text: 'Download the APK to scan shared files and watched folders on your phone.', href: 'https://github.com/kaustubhdua/Satark/releases', tag: 'Android APK', Icon: Download, external: true },
    ],
  },
];

export const MODULE_COUNT = WORLDS.reduce((n, w) => n + w.items.length, 0);

export default function MissionSelect() {
  const root = useRef<HTMLDivElement>(null);

  // Arrow keys move between cartridges, like a game-select screen. Tab order still works.
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const keys = ['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    const items = Array.from(root.current?.querySelectorAll<HTMLAnchorElement>('a.cart') ?? []);
    const index = items.findIndex(el => el === document.activeElement);
    if (index < 0) return;
    event.preventDefault();
    const cols = Math.max(1, Math.round(
      (root.current?.querySelector('.cart-row')?.clientWidth ?? 1) / (items[0]?.clientWidth || 1)));
    let next = index;
    if (event.key === 'ArrowRight') next = index + 1;
    else if (event.key === 'ArrowLeft') next = index - 1;
    else if (event.key === 'ArrowDown') next = index + cols;
    else if (event.key === 'ArrowUp') next = index - cols;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = items.length - 1;
    items[Math.min(items.length - 1, Math.max(0, next))]?.focus();
  }

  return (
    <section className="mission-select" id="missions" aria-labelledby="mission-title">
      <div className="mission-hud" role="group" aria-label="SATARK at a glance">
        <span><b>{MODULE_COUNT}</b> modules</span>
        <span><b>{RULES.length}</b> detection rules</span>
        <span><b>0</b> accounts needed for local checks</span>
        <span className="hud-ok"><i aria-hidden="true" /> Runs in this browser</span>
      </div>
      <div className="mission-head">
        <div className="sentinel-overline">Mission select</div>
        <h2 id="mission-title">Choose your mission.</h2>
        <p>Every SATARK feature in one place. Use the arrow keys or tap a cartridge to start.</p>
      </div>
      <div ref={root} onKeyDown={onKeyDown}>
        {WORLDS.map(world => (
          <div className="world" key={world.id} aria-labelledby={'world-' + world.id}>
            <h3 id={'world-' + world.id}><span>{world.name}</span><small>{world.blurb}</small></h3>
            <div className="cart-row">
              {world.items.map(({ level, title, text, href, tag, Icon, external }) => (
                <a className="cart" href={href} key={title}
                  {...(external ? { target: '_blank', rel: 'noopener noreferrer' } : {})}>
                  <span className="cart-level" aria-hidden="true">LV {level}</span>
                  <span className="cart-icon" aria-hidden="true"><Icon size={22} /></span>
                  <strong>{title}</strong>
                  <span className="cart-text">{text}</span>
                  <span className="cart-foot"><em>{tag}</em><span className="cart-go" aria-hidden="true">▶</span></span>
                  {external && <span className="sr-only"> (opens GitHub releases in a new tab)</span>}
                </a>
              ))}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
