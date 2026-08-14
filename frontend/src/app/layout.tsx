import type { Metadata } from 'next';
import './globals.css';
import Sidebar from '@/components/Sidebar';
import TopBar from '@/components/TopBar';
import { QueryProvider } from './providers';

export const metadata: Metadata = {
  title: 'XENO Security',
  description: 'Платформа сканирования безопасности инфраструктуры',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="ru" className="dark">
      <head>
        <link
          href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="bg-[#0b0f19] text-slate-200 font-['Inter',sans-serif] h-screen flex flex-col overflow-hidden">
        <QueryProvider>
          <TopBar />
          <div className="flex flex-1 overflow-hidden">
            <Sidebar />
            <main className="flex-1 overflow-y-auto p-4 lg:p-5">{children}</main>
          </div>
          {/* Нижняя статусная панель */}
          <footer className="flex h-8 shrink-0 items-center gap-x-4 gap-y-0 border-t border-[#1f2937] bg-[#0d1220] px-4 text-[11px] text-[#6b7280]">
            <span className="flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-[#22c55e]" />
              <span className="text-slate-300">Мониторинг:</span>
              <span className="text-[#22c55e]">активен</span>
            </span>
            <span className="hidden sm:inline text-[#374151]">|</span>
            <span className="hidden sm:inline">
              Сеть: <span className="font-mono text-slate-300">192.168.3.0/24</span>
            </span>
            <span className="ml-auto hidden lg:inline font-mono">XENO Security · локальный контур</span>
          </footer>
        </QueryProvider>
      </body>
    </html>
  );
}
