import { NextResponse } from 'next/server';
import registry from '@/lib/models/registry.json';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  return NextResponse.json(registry, {
    headers: { 'Cache-Control': 'no-store' },
  });
}
