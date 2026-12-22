'use client';

import { useRef, useState, type CSSProperties, type KeyboardEvent } from 'react';
import { RULES } from '../lib/detection-engine.mjs';
import {
  ScanSearch, ShieldCheck, ShieldAlert, ScanLine, FileText, Image as ImageIcon, Film, FolderKanban, Terminal,
  BookOpen, Fingerprint, Radar, SearchCheck, Eye, Activity, FileSearch,
} from './icons';

type Cartridge = {
  level: string;
  title: string;
  text: string;
  href: string;
  tag: string;
  Icon: typeof ScanSearch;
};

const WORLDS: Array<{ id: string; name: string; items: Cartridge[] }> = [
  {
    id: 'check', name: 'WORLD 1 · CHECK',
    items: [
      { level: '01', title: 'Message or link triage', text: 'Paste suspicious text or a URL and see the signals behind the score.', href: '/investigate', tag: 'In-browser', Icon: ScanSearch },
      { level: '02', title: 'URL inspector', text: 'Take a link apart to see where it really goes. It is only opened if you ask.', href: '/url', tag: 'In-browser', Icon: Radar },
      { level: '03', title: 'QR decoder', text: 'Read a QR code as text before your phone acts on it.', href: '/qr', tag: 'In-browser', Icon: ScanLine },
      { level: '04', title: 'Document review', text: 'Read a PDF, including scanned pages, and flag pressure and payment cues.', href: '/pdf-review', tag: 'In-browser', Icon: FileText },
      { level: '05', title: 'Image inspector', text: 'Read a picture’s metadata and take its fingerprint.', href: '/image-review', tag: 'In-browser', Icon: ImageIcon },
      { level: '06', title: 'Video frame sampler', text: 'Pull up to six frames from a clip. No deepfake verdicts.', href: '/media-review', tag: 'In-browser', Icon: Film },
    ],
  },
  {
    id: 'command', name: 'WORLD 2 · COMMAND',
    items: [
      { level: '07', title: 'FIRSTLIGHT', text: 'Import evidence, reconstruct the timeline and verify findings. You approve every move.', href: '/firstlight', tag: 'Workspace', Icon: ShieldCheck },
      { level: '08', title: 'Cases', text: 'Keep cases, notes and evidence together, with a history no one can quietly edit.', href: '/cases', tag: 'Workspace', Icon: FolderKanban },
      { level: '09', title: 'Reports', text: 'Save a report and export it with a fingerprint anyone can check.', href: '/reports', tag: 'Workspace', Icon: Fingerprint },
      { level: '10', title: 'Evidence assistant', text: 'Ask questions about your evidence and draft a report where every line quotes its source. A person approves it.', href: '/evidence-assistant', tag: 'Workspace', Icon: FileSearch },
      { level: '11', title: 'Endpoint sensor', text: `Paste Linux auth logs. ${RULES.length} built-in rules flag brute force, root logins and persistence.`, href: '/native-sensor', tag: 'In-browser', Icon: Terminal },
      { level: '12', title: 'Trace an attack', text: 'Import process, file and network events and see which program did what, what it touched and the smallest step that stops it.', href: '/causal', tag: 'In-browser', Icon: ShieldAlert },
      { level: '13', title: 'All tools', text: 'Every tool, what it checks and what it cannot tell you.', href: '/tools', tag: 'Guide', Icon: Activity },
    ],
  },
  {
    id: 'train', name: 'WORLD 3 · TRAIN',
    items: [
      { level: '13', title: 'Academy', text: 'Short lessons on urgency, impersonation and payment pressure.', href: '/learn', tag: 'Learn', Icon: BookOpen },
      { level: '14', title: 'Scam challenge', text: 'Spot the red flags in realistic examples and see why each choice scores.', href: '/challenge', tag: 'Play', Icon: SearchCheck },
      { level: '15', title: 'Classroom', text: 'Run the exercises with a group, with facilitator notes.', href: '/classroom', tag: 'Learn', Icon: Eye },
    ],
  },
  {
    id: 'files', name: 'WORLD 4 · FILE GUARD',
    items: [
      { level: '16', title: 'File Guard', text: 'Catch fake file extensions and auto-run tricks before you open a file. Nothing is uploaded or opened.', href: '/file-guard', tag: 'In-browser', Icon: ShieldCheck },
    ],
  },
];

export default function MissionSelect() {
  const root = useRef<HTMLDivElement>(null);
  const tabs = useRef<Array<HTMLButtonElement | null>>([]);
  const [active, setActive] = useState(0);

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

  // Left and right arrows on the world tabs switch worlds, as in the ARIA tabs pattern.
  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const keys: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: WORLDS.length - 1 };
    if (!(event.key in keys)) return;
    event.preventDefault();
    const next = (keys[event.key] + WORLDS.length) % WORLDS.length;
    setActive(next);
    tabs.current[next]?.focus();
  }

  const world = WORLDS[active];
  return (
    <section className="mission-select" id="missions" aria-labelledby="mission-title">
      <div className="mission-head">
        <div className="sentinel-overline">Mission select</div>
        <h2 id="mission-title">Choose your mission.</h2>
      </div>
      <div className="world-deck">
        <div className="world-tabs" role="tablist" aria-label="Worlds">
          {WORLDS.map((w, index) => {
            const [number, name] = w.name.split(' · ');
            return (
              <button key={w.id} type="button" role="tab" id={'world-tab-' + w.id} aria-controls={'world-panel-' + w.id}
                aria-selected={index === active} tabIndex={index === active ? 0 : -1}
                ref={el => { tabs.current[index] = el; }}
                className="world-tab" onClick={() => setActive(index)} onKeyDown={event => onTabKey(event, index)}>
                <span className="world-tab-number">{number.replace('WORLD', 'World')}</span>
                <span className="world-tab-name">{name.charAt(0) + name.slice(1).toLowerCase()}</span>
                <span className="world-tab-count">{w.items.length} {w.items.length === 1 ? 'level' : 'levels'}</span>
              </button>
            );
          })}
        </div>
        <div className="world-stage" role="tabpanel" id={'world-panel-' + world.id} aria-labelledby={'world-tab-' + world.id}
          ref={root} onKeyDown={onKeyDown} key={world.id}>
          <div className="cart-row">
            {world.items.map(({ level, title, text, href, tag, Icon }, i) => (
              <a className="cart" href={href} key={title} style={{ '--deal': i } as CSSProperties}>
                <span className="cart-level" aria-hidden="true">LV {level}</span>
                <span className="cart-icon" aria-hidden="true"><Icon size={22} /></span>
                <strong>{title}</strong>
                <span className="cart-text">{text}</span>
                <span className="cart-foot"><em>{tag}</em><span className="cart-go" aria-hidden="true">▶</span></span>
              </a>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
