import type { Metadata } from 'next';
import './globals.css';
import AuthShell from '@/components/AuthShell';
import { QueryProvider } from './providers';

export const metadata: Metadata = { title: 'XENO Security', description: 'Платформа управления поверхностью атаки и уязвимостями' };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return <html lang="ru" className="dark" suppressHydrationWarning><body suppressHydrationWarning className="bg-[#0b0f19] text-slate-200 h-screen flex flex-col overflow-hidden"><QueryProvider><AuthShell>{children}</AuthShell></QueryProvider></body></html>;
}
