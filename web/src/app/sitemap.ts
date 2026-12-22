import type { MetadataRoute } from 'next';

const BASE = (process.env.NEXT_PUBLIC_SATARK_PUBLIC_BASE_URL || 'https://satark-rose.vercel.app').replace(/\/+$/, '');

// Public, indexable routes only. Sign-in, password reset, email verification, invitation and API
// routes are left out on purpose (see robots.ts).
const PUBLIC_ROUTES: Array<{ path: string; priority: number }> = [
  { path: '/', priority: 1 },
  { path: '/investigate', priority: 0.9 },
  { path: '/accuracy', priority: 0.8 },
  { path: '/plans', priority: 0.8 },
  { path: '/tools', priority: 0.7 },
  { path: '/url', priority: 0.7 },
  { path: '/image-review', priority: 0.7 },
  { path: '/qr', priority: 0.7 },
  { path: '/pdf-review', priority: 0.7 },
  { path: '/media-review', priority: 0.7 },
  { path: '/file-guard', priority: 0.7 },
  { path: '/firstlight', priority: 0.7 },
  { path: '/evidence-assistant', priority: 0.6 },
  { path: '/cases', priority: 0.6 },
  { path: '/reports', priority: 0.5 },
  { path: '/native-sensor', priority: 0.5 },
  { path: '/causal', priority: 0.5 },
  { path: '/learn', priority: 0.6 },
  { path: '/challenge', priority: 0.5 },
  { path: '/classroom', priority: 0.5 },
  { path: '/privacy', priority: 0.3 },
  { path: '/terms', priority: 0.3 },
];

export default function sitemap(): MetadataRoute.Sitemap {
  return PUBLIC_ROUTES.map(({ path, priority }) => ({
    url: path === '/' ? BASE : `${BASE}${path}`,
    changeFrequency: 'monthly',
    priority,
  }));
}
