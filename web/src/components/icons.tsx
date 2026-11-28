// SATARK's own icon set: 24x24 stroke icons drawn in-house (no third-party icon package).
// API mirrors what the app needs: <Icon size={16} aria-hidden="true" className="…" />.
import type { SVGProps } from 'react';

type IconProps = Omit<SVGProps<SVGSVGElement>, 'children'> & { size?: number | string };

const shield = 'M12 3 5 6v5c0 5 3 8.5 7 10 4-1.5 7-5 7-10V6z';

const paths: Record<string, string[]> = {
  ArrowRight: ['M5 12h14', 'm13 6 6 6-6 6'],
  ArrowLeft: ['M19 12H5', 'm11 6-6 6 6 6'],
  ArrowUpRight: ['M7 17 17 7', 'M8 7h9v9'],
  ChevronRight: ['m9 6 6 6-6 6'],
  ChevronDown: ['m6 9 6 6 6-6'],
  Check: ['m5 12.5 4.5 4.5L19 7'],
  CheckCircle2: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'm8 12.5 3 3 5-6'],
  X: ['M6 6l12 12', 'M18 6 6 18'],
  Menu: ['M4 7h16', 'M4 12h16', 'M4 17h16'],
  ShieldCheck: [shield, 'm9 12 2.2 2.2L15.5 10'],
  ShieldAlert: [shield, 'M12 8.5v4', 'M12 15.5h.01'],
  LockKeyhole: ['M6 11h12v9H6z', 'M8.5 11V8a3.5 3.5 0 0 1 7 0v3', 'M12 14.5v2.5'],
  Fingerprint: ['M12 4a6.5 6.5 0 0 0-6.5 6.5V13', 'M12 4a6.5 6.5 0 0 1 6.5 6.5V12', 'M12 8a2.5 2.5 0 0 0-2.5 2.5c0 3-.5 5.5-2 8', 'M12 8a2.5 2.5 0 0 1 2.5 2.5c0 3 .2 5.5 1.5 8', 'M12 12v1.5c0 2.5-.5 4.5-1.5 6.5'],
  FileText: ['M7 3h7l5 5v13H7z', 'M14 3v5h5', 'M9.5 13h6', 'M9.5 17h6'],
  FileSearch: ['M7 3h7l5 5v6', 'M14 3v5h5', 'M7 3v18h5', 'M16 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z', 'm18.3 19.3 2.2 2.2'],
  BookOpen: ['M3 5.5C5.5 4.5 9 4.5 12 6.5V20c-3-2-6.5-2-9-1z', 'M21 5.5c-2.5-1-6-1-9 1V20c3-2 6.5-2 9-1z'],
  ScanLine: ['M4 8V5h3', 'M20 8V5h-3', 'M4 16v3h3', 'M20 16v3h-3', 'M4 12h16'],
  ScanSearch: ['M4 8V5h3', 'M20 8V5h-3', 'M4 16v3h3', 'M20 16v3h-3', 'M11 15a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'm13.6 13.6 2.4 2.4'],
  Eye: ['M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z', 'M12 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z'],
  ListFilter: ['M4 6h16', 'M7 12h10', 'M10 18h4'],
  Radar: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 16.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9z', 'M12 12l6-6'],
  Clock3: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7v5h4'],
  SearchCheck: ['M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z', 'm20 20-4-4', 'm8.5 11 2 2 3.5-4'],
  UserCheck: ['M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6', 'm16 11 2 2 4-4'],
  Image: ['M4 5h16v14H4z', 'M8.5 10a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z', 'm4 17 5-5 4 4 3-3 4 4'],
  Film: ['M4 4h16v16H4z', 'M8 4v16', 'M16 4v16', 'M4 9h4', 'M4 15h4', 'M16 9h4', 'M16 15h4'],
  Video: ['M3 7h12v10H3z', 'm15 11 6-3v8l-6-3'],
  FolderKanban: ['M3 6h6l2 2h10v11H3z', 'M8 12v4', 'M12 12v2', 'M16 12v5'],
  Terminal: ['M4 5h16v14H4z', 'm8 10 3 2-3 2', 'M13 15h3'],
  Activity: ['M3 12h4l3-7 4 14 3-7h4'],
  RefreshCw: ['M20 8a8 8 0 0 0-14-2L4 8', 'M4 4v4h4', 'M4 16a8 8 0 0 0 14 2l2-2', 'M20 20v-4h-4'],
  RotateCcw: ['M4 12a8 8 0 1 0 2.5-5.8L4 8', 'M4 4v4h4'],
  Download: ['M12 4v11', 'm7 11 5 5 5-5', 'M5 20h14'],
  AlertTriangle: ['M12 4 2.8 20h18.4z', 'M12 10v4.5', 'M12 17.5h.01'],
  Sparkles: ['M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z', 'M19 16l.8 2.2 2.2.8-2.2.8L19 22l-.8-2.2L16 19l2.2-.8z'],
};

function make(name: string) {
  const d = paths[name];
  function Icon({ size = 24, strokeWidth = 2, className, ...rest }: IconProps) {
    return (
      <svg xmlns="http://www.w3.org/2000/svg" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round" className={className} focusable="false" aria-hidden={rest['aria-label'] ? undefined : true} {...rest}>
        {d.map((p) => <path key={p} d={p} />)}
      </svg>
    );
  }
  Icon.displayName = name;
  return Icon;
}

export const ArrowRight = make('ArrowRight'); export const ArrowLeft = make('ArrowLeft'); export const ArrowUpRight = make('ArrowUpRight');
export const ChevronRight = make('ChevronRight'); export const ChevronDown = make('ChevronDown'); export const Check = make('Check');
export const CheckCircle2 = make('CheckCircle2'); export const X = make('X'); export const Menu = make('Menu');
export const ShieldCheck = make('ShieldCheck'); export const ShieldAlert = make('ShieldAlert'); export const LockKeyhole = make('LockKeyhole');
export const Fingerprint = make('Fingerprint'); export const FileText = make('FileText'); export const FileSearch = make('FileSearch');
export const BookOpen = make('BookOpen'); export const ScanLine = make('ScanLine'); export const ScanSearch = make('ScanSearch');
export const Eye = make('Eye'); export const ListFilter = make('ListFilter'); export const Radar = make('Radar'); export const Clock3 = make('Clock3');
export const SearchCheck = make('SearchCheck'); export const UserCheck = make('UserCheck'); export const Image = make('Image');
export const Film = make('Film'); export const Video = make('Video'); export const FolderKanban = make('FolderKanban');
export const Terminal = make('Terminal'); export const Activity = make('Activity'); export const RefreshCw = make('RefreshCw');
export const RotateCcw = make('RotateCcw'); export const Download = make('Download'); export const AlertTriangle = make('AlertTriangle');
export const Sparkles = make('Sparkles');
export const ICON_NAMES = Object.keys(paths);
