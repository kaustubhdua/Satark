import type { Metadata } from 'next';
import type { ReactNode } from 'react';

// The page itself is a client component, so its title is set here where the server can render it.
export const metadata: Metadata = { title: 'Accept your invitation', robots: { index: false, follow: false } };

export default function Layout({ children }: { children: ReactNode }) {
  return children;
}
