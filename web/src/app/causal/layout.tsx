import type { Metadata } from 'next';
import type { ReactNode } from 'react';

// The page itself is a client component, so its title is set here where the server can render it.
export const metadata: Metadata = {
  title: 'Trace an attack',
  description: 'Trace which program did what, what it touched and the smallest step that stops it, in your browser.',
};

export default function Layout({ children }: { children: ReactNode }) {
  return children;
}
