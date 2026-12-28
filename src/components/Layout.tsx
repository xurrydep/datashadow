import type { ReactNode } from "react";
import { Sidebar } from "./Sidebar";

export type PageId =
  | "dashboard"
  | "new-analysis"
  | "recent-scans"
  | "reports"
  | "cleaning-history"
  | "settings";

interface LayoutProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  title: string;
  subtitle: string;
  children: ReactNode;
}

export function Layout({ activePage, onNavigate, title, subtitle, children }: LayoutProps) {
  return (
    <div className="min-h-screen bg-base-950 text-slate-100 flex">
      <Sidebar activePage={activePage} onNavigate={onNavigate} />
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="border-b border-white/5 px-8 py-6 bg-base-950/80 backdrop-blur">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-xs uppercase tracking-[0.24em] text-slate-500 mb-2">
                DataShadow
              </p>
              <h1 className="text-2xl font-semibold text-slate-100">{title}</h1>
              <p className="text-sm text-slate-400 mt-1">{subtitle}</p>
            </div>
            <div className="hidden md:flex items-center gap-2 text-xs text-slate-400">
              <span className="inline-block h-2 w-2 rounded-full bg-emerald-400" />
              Yerel analiz modu
            </div>
          </div>
        </header>
        <main className="flex-1 p-8">{children}</main>
      </div>
    </div>
  );
}
