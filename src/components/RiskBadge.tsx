import type { RiskLevel } from "../types/analysis";

const STYLES: Record<RiskLevel, string> = {
  critical: "bg-red-500/15 text-red-300 border-red-500/30",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  medium: "bg-yellow-500/15 text-yellow-200 border-yellow-500/30",
  low: "bg-blue-500/15 text-blue-300 border-blue-500/30",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};

const LABELS: Record<RiskLevel, string> = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
  info: "INFO",
};

export function RiskBadge({ level }: { level: RiskLevel }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border text-[10px] font-semibold tracking-wider ${STYLES[level]}`}
    >
      {LABELS[level]}
    </span>
  );
}
