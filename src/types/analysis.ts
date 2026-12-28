export type RiskLevel = "critical" | "high" | "medium" | "low" | "info";

export interface FileInfo {
  path: string;
  name: string;
  extension: string;
  size_bytes: number;
  mime_hint: string | null;
  modified_at: string | null;
  created_at: string | null;
  readonly: boolean;
}

export interface Finding {
  id: string;
  category: "metadata" | "hidden" | "document" | "image" | "archive" | "system";
  key: string;
  label: string;
  value: string;
  location: string;
  risk: RiskLevel;
  reason: string;
  impact: string;
  recommendation: string;
  cleanable: boolean;
  source: string;
}

export interface AnalysisSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface AnalysisResult {
  schema_version: "1.0";
  file: FileInfo;
  status: "ok" | "partial" | "error";
  findings: Finding[];
  errors: string[];
  summary: AnalysisSummary;
}

export interface CommandError {
  code: string;
  message: string;
}
