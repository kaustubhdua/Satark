import type { MetadataRoute } from 'next';

const BASE = (process.env.NEXT_PUBLIC_SATARK_PUBLIC_BASE_URL || 'https://satark-rose.vercel.app').replace(/\/+$/, '');

// Account, token and API routes are not for search results.
const PRIVATE_PATHS = ['/login', '/reset-password', '/verify-email', '/accept-invitation', '/api'];

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [{ userAgent: '*', allow: '/', disallow: PRIVATE_PATHS }],
    sitemap: `${BASE}/sitemap.xml`,
    host: BASE,
  };
}
