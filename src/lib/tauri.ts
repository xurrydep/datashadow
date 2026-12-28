import { invoke } from "@tauri-apps/api/core";
import type { AnalysisResult, FileInfo } from "../types/analysis";

export async function getFileInfo(path: string): Promise<FileInfo> {
  return invoke<FileInfo>("get_file_info", { path });
}

export async function analyzeFile(path: string): Promise<AnalysisResult> {
  return invoke<AnalysisResult>("analyze_file", { path });
}
