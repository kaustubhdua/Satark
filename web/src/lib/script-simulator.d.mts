export type SimStep = { line: number; command: string; effect: string; why?: string; needs_admin?: boolean; destructive?: boolean;
  network?: boolean; runs_remote_code?: boolean; persistence?: string[]; deleted?: string[] };
export type SimBrief = { line: number; command: string; why: string };
export const MAX_SCRIPT_CHARS: number;
export const LABEL: string;
export function normpath(path: string): string;
export function fnmatchcase(name: string, pattern: string): boolean;
export function shlexSplit(text: string): string[];
export function simulate(script: string, options?: { listing?: string[]; home?: string; asRoot?: boolean }): {
  label: string; risk: 'high' | 'medium' | 'low';
  affected: { deleted: string[]; created: string[]; permissions_changed: string[]; sensitive: string[] };
  persistence: string[]; needs_admin: SimBrief[]; destructive: SimBrief[]; network: SimBrief[]; containment: string[];
  steps: SimStep[]; not_simulated: { line: number; command: string }[];
};
