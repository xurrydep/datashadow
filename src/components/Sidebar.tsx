import type { PageId } from "./Layout";

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
}

const NAV_ITEMS: Array<{ id: PageId; label: string; hint: string }> = [
  { id: "dashboard", label: "Dashboard", hint: "Genel bakış" },
  { id: "new-analysis", label: "Yeni Analiz", hint: "Dosya incele" },
  { id: "recent-scans", label: "Son Taramalar", hint: "Geçmiş" },
  { id: "reports", label: "Raporlar", hint: "Dışa aktar" },
  { id: "cleaning-history", label: "Temizleme", hint: "Geçmiş" },
  { id: "settings", label: "Ayarlar", hint: "Yapılandırma" },
];

function LogoMark() {
  return (
    <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-teal-400/90 to-cyan-500/70 flex items-center justify-center shadow-panel">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 3v18M3 12h18M7 7l10 10M17 7 7 17"
          stroke="#081216"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
      </svg>
    </div>
  );
}

export function Sidebar({ activePage, onNavigate }: SidebarProps) {
  return (
    <aside className="w-72 shrink-0 border-r border-white/5 bg-[#0a0f15] px-4 py-6 flex flex-col">
      <div className="px-3 mb-8 flex items-center gap-3">
        <LogoMark />
        <div>
          <div className="text-base font-semibold tracking-wide text-slate-100">DataShadow</div>
          <div className="text-[11px] text-slate-500 tracking-wide">
            Your Files Reveal More Than You Think
          </div>
        </div>
      </div>

      <nav className="space-y-1">
        {NAV_ITEMS.map((item) => {
          const active = item.id === activePage;
          return (
            <button
              key={item.id}
              onClick={() => onNavigate(item.id)}
              className={[
                "w-full text-left px-3 py-3 rounded-lg transition-colors border",
                active
                  ? "bg-white/[0.06] border-white/10 text-slate-100"
                  : "bg-transparent border-transparent text-slate-400 hover:text-slate-200 hover:bg-white/[0.03]",
              ].join(" ")}
            >
              <div className="flex items-center justify-between gap-3">
                <span className="text-sm font-medium">{item.label}</span>
                <span className="text-[10px] uppercase tracking-wider text-slate-500">
                  {item.hint}
                </span>
              </div>
            </button>
          );
        })}
      </nav>

      <div className="mt-auto px-3 pt-6 border-t border-white/5">
        <div className="rounded-lg bg-white/[0.03] border border-white/5 p-3">
          <div className="text-xs font-medium text-slate-300">Phase 1 — Foundation</div>
          <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
            Yerel iskelet aktif. Metadata tarayıcıları Phase 2'de eklenecek.
          </p>
        </div>
      </div>
    </aside>
  );
}
