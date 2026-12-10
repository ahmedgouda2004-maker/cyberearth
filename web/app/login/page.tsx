import type { Metadata } from 'next';
import LoginView from '@/components/LoginView';

export const metadata: Metadata = {
  title: 'Sign in · CyberEarth',
  robots: { index: false, follow: false },
};

export default function LoginPage() {
  return <LoginView />;
}
