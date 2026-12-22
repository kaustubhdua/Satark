import type { Metadata, Viewport } from 'next';
import '@fontsource/press-start-2p/400.css';
import '@fontsource/vt323/400.css';
import '@fontsource/pixelify-sans/400.css';
import '@fontsource/pixelify-sans/500.css';
import '@fontsource/pixelify-sans/700.css';
import './theme.css';
import ArcadeAtmosphere from '../components/arcade-atmosphere';
import ArcadeParallax from '../components/arcade-parallax';
import { ArcadeCabinetBack, ArcadeCabinetFront } from '../components/arcade-cabinet';
import MotionBridge from '../components/motion-bridge';
import SiteFooter from './site-footer';

const SITE_URL = (process.env.NEXT_PUBLIC_SATARK_PUBLIC_BASE_URL || 'https://satark-rose.vercel.app').replace(/\/+$/, '');
const SITE_TITLE = 'SATARK — Digital Security Workspace';
const SITE_DESCRIPTION = 'Check suspicious messages, links, images and files in your browser, with each warning sign explained in plain words. Nothing you check is uploaded.';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: { default: SITE_TITLE, template: '%s · SATARK' },
  description: SITE_DESCRIPTION,
  applicationName: 'SATARK',
  // './' resolves to each page's own address, so pages do not all claim the home page as canonical.
  alternates: { canonical: './' },
  openGraph: {
    type: 'website',
    siteName: 'SATARK',
    title: SITE_TITLE,
    description: SITE_DESCRIPTION,
    url: '/',
    locale: 'en_IN',
  },
  twitter: {
    card: 'summary',
    title: SITE_TITLE,
    description: SITE_DESCRIPTION,
  },
};

export const viewport: Viewport = { themeColor: '#090714', colorScheme: 'dark' };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body><ArcadeCabinetBack /><ArcadeAtmosphere /><ArcadeParallax />{children}<SiteFooter /><MotionBridge /><ArcadeCabinetFront /></body>
    </html>
  );
}
