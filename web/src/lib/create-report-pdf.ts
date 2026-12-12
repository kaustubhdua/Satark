export type PrintableReportSection = {
  heading: string;
  body: string;
};

type PdfDocumentDefinition = Record<string, unknown>;
type PdfMakeBrowser = {
  addVirtualFileSystem(files: Record<string, string>): void;
  createPdf(definition: PdfDocumentDefinition): { download(filename: string): void | Promise<void> };
};

const MAX_REPORT_CHARS = 300_000;

function safeFilename(value: string): string {
  const normalized = value.normalize('NFKD').replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase();
  return (normalized.slice(0, 64) || 'satark-report') + '.pdf';
}

/** Generate a downloadable, text-only PDF locally in the browser using pdfmake's bundled Roboto font. */
export async function createReportPdf(title: string, sections: PrintableReportSection[], filename = title): Promise<void> {
  const totalChars = title.length + sections.reduce((sum, section) => sum + section.heading.length + section.body.length, 0);
  if (totalChars > MAX_REPORT_CHARS) throw new Error('This report is too large to export as one PDF. Export the JSON record instead.');

  const [{ default: pdfMakeModule }, { default: vfsModule }] = await Promise.all([
    import('pdfmake/build/pdfmake'),
    import('pdfmake/build/vfs_fonts'),
  ]);
  const pdfMake = pdfMakeModule as unknown as PdfMakeBrowser;
  const vfs = vfsModule as unknown as Record<string, string>;
  pdfMake.addVirtualFileSystem(vfs);

  const generatedAt = new Date().toISOString();
  const definition: PdfDocumentDefinition = {
    pageSize: 'A4',
    pageMargins: [48, 58, 48, 54],
    info: { title, subject: 'SATARK investigation review', creator: 'SATARK' },
    defaultStyle: { font: 'Roboto', fontSize: 10, lineHeight: 1.25, color: '#182235' },
    styles: {
      eyebrow: { fontSize: 8, bold: true, color: '#5126d7', margin: [0, 0, 0, 4] },
      title: { fontSize: 22, bold: true, color: '#182235', margin: [0, 0, 0, 6] },
      subtitle: { fontSize: 8.5, color: '#46546b', margin: [0, 0, 0, 14] },
      metaLabel: { fontSize: 8, bold: true, color: '#46546b' },
      metaValue: { fontSize: 8.5, color: '#182235' },
      section: { fontSize: 12, bold: true, color: '#5126d7', margin: [0, 14, 0, 5], keepWithNext: true },
      body: { fontSize: 9.5, lineHeight: 1.32, preserveLeadingSpaces: true },
      boundary: { fontSize: 8, color: '#46546b', margin: [0, 16, 0, 0] },
    },
    header: (currentPage: number) => ({
      text: currentPage === 1 ? '' : 'SATARK · INCIDENT REVIEW',
      alignment: 'right', margin: [48, 22, 48, 0], fontSize: 8, color: '#63708a',
    }),
    footer: (currentPage: number, pageCount: number) => ({
      text: `Page ${currentPage} of ${pageCount} · Generated ${generatedAt}`,
      alignment: 'center', margin: [48, 0, 48, 22], fontSize: 8, color: '#63708a',
    }),
    content: [
      { text: 'SATARK · FIRSTLIGHT INVESTIGATION REPORT', style: 'eyebrow' },
      { text: title, style: 'title' },
      { text: `Generated ${generatedAt} · Structured incident review export`, style: 'subtitle' },
      {
        table: {
          widths: ['auto', '*', 'auto', '*'],
          body: [
            [
              { text: 'Sections', style: 'metaLabel' },
              { text: String(sections.length), style: 'metaValue' },
              { text: 'Classification', style: 'metaLabel' },
              { text: 'Triage & Review Export', style: 'metaValue' },
            ],
          ],
        },
        layout: 'lightHorizontalLines',
        margin: [0, 0, 0, 10],
      },
      ...sections.flatMap(({ heading, body }) => [
        { text: heading, style: 'section' },
        { text: body || 'None recorded.', style: 'body' },
      ]),
      {
        text: 'Triage output only. This report does not prove source authenticity, maliciousness, safety, or forensic chain of custody. Verify important claims independently.',
        style: 'boundary',
      },
    ],
  };

  await pdfMake.createPdf(definition).download(safeFilename(filename));
}
