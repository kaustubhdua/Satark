import Link from 'next/link';

const workspace = [
  { href: '/investigate', label: 'Investigate' },
  { href: '/tools', label: 'All tools' },
  { href: '/firstlight', label: 'FIRSTLIGHT' },
  { href: '/learn', label: 'Academy' },
  { href: '/accuracy', label: 'How accurate is it?' },
  { href: '/plans', label: 'Plans' },
];
const records = [
  { href: '/cases', label: 'Cases' },
  { href: '/reports', label: 'Reports' },
  { href: '/login', label: 'Sign in' },
  { href: '/privacy', label: 'Privacy' },
  { href: '/terms', label: 'Terms' },
];

export default function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <div>
          <Link href="/" className="footer-brand"><span className="footer-brand-mark" aria-hidden="true">S</span> SATARK</Link>
          <p className="footer-blurb">Security checks for messages, links and files, and investigations for teams.</p>
        </div>
        <nav className="footer-col" aria-label="Workspace links">
          <h2>Workspace</h2>
          <ul>{workspace.map(l => <li key={l.href}><Link href={l.href}>{l.label}</Link></li>)}</ul>
        </nav>
        <nav className="footer-col" aria-label="Records links">
          <h2>Records</h2>
          <ul>{records.map(l => <li key={l.href}><Link href={l.href}>{l.label}</Link></li>)}</ul>
        </nav>
        <p className="footer-legal">Results are guidance, not a verdict. When in doubt, check with the sender through a channel you trust.</p>
      </div>
    </footer>
  );
}
