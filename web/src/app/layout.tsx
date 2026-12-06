import type { Metadata, Viewport } from 'next';
import '@fontsource/press-start-2p/400.css';
import '@fontsource/vt323/400.css';
import '@fontsource/pixelify-sans/400.css';
import '@fontsource/pixelify-sans/500.css';
import '@fontsource/pixelify-sans/700.css';
import './globals.css';
import './design-system.css';
import './arcade-refresh.css';
import './satark-redesign.css';
import './satark-arcade-finish.css';
import './satark-arcade-pro.css';
import './satark-arcade-reboot.css';
import RouteExperience from './route-experience';
import ArcadeAtmosphere from '../components/arcade-atmosphere';
import { ArcadeCabinetBack, ArcadeCabinetFront } from '../components/arcade-cabinet';
import SiteFooter from './site-footer';
import { LocalModeNotice } from './local-workspace-panel';

export const metadata: Metadata = {
  title: 'SATARK — Digital Security Workspace',
  description: 'Investigate suspicious digital content with evidence-backed security checks.',
};

export const viewport: Viewport = { themeColor: '#090714', colorScheme: 'dark' };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body><ArcadeCabinetBack /><ArcadeAtmosphere /><RouteExperience /><LocalModeNotice />{children}<SiteFooter /><ArcadeCabinetFront /></body>
    </html>
  );
}
