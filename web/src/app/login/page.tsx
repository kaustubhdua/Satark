import LoginClient from './login-client';
import { hostedApiConfigured } from '../../lib/health-snapshot.mjs';

// Server component: it knows whether this deployment has the hosted API, so the first render is already correct.
export default function LoginPage() {
  return <LoginClient hostedByServer={hostedApiConfigured(process.env)} />;
}
