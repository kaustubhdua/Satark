export type ImportedCsvEvent = { id: string; timestamp: string; source: string; kind: string; summary: string; };
export const FIRSTLIGHT_IMPORT_ACCEPT: string;
export function parseCsv(text: string): ImportedCsvEvent[];
export function parseIsoTimestamp(value: unknown): string | null;
