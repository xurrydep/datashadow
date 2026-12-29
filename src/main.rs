#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;
mod cleaning;
mod commands;
mod error;
mod history;
mod models;
mod reporting;
mod risk;
mod scanners;

use commands::file_info;
use models::file_info::{AnalysisResult, FileInfo};
use slint::{ModelRc, VecModel};

slint::include_modules!();

fn main() -> Result<(), slint::PlatformError> {
    let app = AppWindow::new()?;
    let weak = app.as_weak();
    let recent = history::load_recent(10);
    if !recent.is_empty() {
        app.set_status_text(format!("Ready. {} recent scan(s) in local history.", recent.len()).into());
        app.set_history_text(format_history(&recent).into());
    }

    {
        let weak = weak.clone();
        app.on_set_page(move |page| {
            let Some(app) = weak.upgrade() else { return; };
            app.set_active_page(page);
        });
    }

    {
        let weak = weak.clone();
        app.on_pick_file(move || {
            let Some(app) = weak.upgrade() else { return; };
            app.set_error_text("".into());
            app.set_status_text("Opening file picker...".into());

            let picked = rfd::FileDialog::new()
                .set_title("Select a file to analyze")
                .pick_file();

            let Some(path) = picked else {
                app.set_status_text("File selection canceled.".into());
                return;
            };

            let path_str = path.to_string_lossy().to_string();
            app.set_selected_path(path_str.clone().into());
            match file_info::get_file_info(&path_str) {
                Ok(info) => {
                    apply_file_info(&app, &info);
                    app.set_status_text("File loaded. Ready to analyze.".into());
                    clear_analysis(&app);
                }
                Err(err) => {
                    app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                    app.set_status_text("Failed to read file information.".into());
                }
            }
        });
    }

    {
        let weak = weak.clone();
        app.on_analyze_file(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Analyzing file locally...".into());
            app.set_analysis_status("RUNNING".into());

            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = file_info::analyze_file(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(analysis) => {
                            let _ = history::save_analysis(&analysis);
                            apply_analysis(&app, &analysis);
                            let recent = history::load_recent(5);
                            app.set_status_text(format!("Analysis completed. Recent scans saved: {}.", recent.len()).into());
                        }
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("Analysis failed.".into());
                            app.set_analysis_status("ERROR".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_clean_copy(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Creating cleaned copy and re-analyzing...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = cleaning::clean_and_compare(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(cmp) => {
                            let r = &cmp.cleaning;
                            let _ = history::save_analysis(&cmp.after);
                            app.set_status_text(format!(
                                "Cleaned copy: {} | SHA256 {} -> {} | findings: {} -> {} (removed: {})",
                                r.cleaned_path,
                                &r.source_sha256[..12],
                                &r.cleaned_sha256[..12],
                                cmp.before.summary.total,
                                cmp.after.summary.total,
                                cmp.removed_findings
                            ).into());
                            // Show after-analysis in the UI so user sees post-clean state.
                            apply_analysis(&app, &cmp.after);
                            let mut notes = r.notes.clone();
                            notes.push(format!("Size: {} -> {} bytes", r.source_size_bytes, r.cleaned_size_bytes));
                            app.set_error_text(notes.join(" | ").into());
                        }
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("Cleaning failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_clean_gps(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Creating GPS-cleaned copy and re-analyzing...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = cleaning::clean_and_compare_with_options(&path, &cleaning::CleaningOptions { remove_all_metadata: false, remove_gps: true, remove_author: false, remove_timestamps: false, remove_software: false });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(cmp) => {
                            let r = &cmp.cleaning;
                            let _ = history::save_analysis(&cmp.after);
                            app.set_status_text(format!(
                                "GPS-cleaned copy: {} | SHA256 {} -> {} | findings: {} -> {} (removed: {})",
                                r.cleaned_path, &r.source_sha256[..12], &r.cleaned_sha256[..12],
                                cmp.before.summary.total, cmp.after.summary.total, cmp.removed_findings
                            ).into());
                            apply_analysis(&app, &cmp.after);
                            let mut notes = r.notes.clone();
                            notes.push(format!("Size: {} -> {} bytes", r.source_size_bytes, r.cleaned_size_bytes));
                            app.set_error_text(notes.join(" | ").into());
                        }
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("GPS cleaning failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_clean_author(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Creating author-cleaned copy and re-analyzing...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = cleaning::clean_and_compare_with_options(&path, &cleaning::CleaningOptions { remove_all_metadata: false, remove_gps: false, remove_author: true, remove_timestamps: false, remove_software: false });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(cmp) => {
                            let r = &cmp.cleaning;
                            let _ = history::save_analysis(&cmp.after);
                            app.set_status_text(format!(
                                "Author-cleaned copy: {} | SHA256 {} -> {} | findings: {} -> {} (removed: {})",
                                r.cleaned_path, &r.source_sha256[..12], &r.cleaned_sha256[..12],
                                cmp.before.summary.total, cmp.after.summary.total, cmp.removed_findings
                            ).into());
                            apply_analysis(&app, &cmp.after);
                            let mut notes = r.notes.clone();
                            notes.push(format!("Size: {} -> {} bytes", r.source_size_bytes, r.cleaned_size_bytes));
                            app.set_error_text(notes.join(" | ").into());
                        }
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("Author cleaning failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_clean_timestamps(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." { app.set_error_text("Select a file first.".into()); return; }
            app.set_error_text("".into());
            app.set_status_text("Creating timestamp-cleaned copy and re-analyzing...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = cleaning::clean_and_compare_with_options(&path, &cleaning::CleaningOptions { remove_all_metadata: false, remove_gps: false, remove_author: false, remove_timestamps: true, remove_software: false });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(cmp) => {
                            let r = &cmp.cleaning;
                            let _ = history::save_analysis(&cmp.after);
                            app.set_status_text(format!("Timestamp-cleaned copy: {} | SHA256 {} -> {} | findings: {} -> {} (removed: {})", r.cleaned_path, &r.source_sha256[..12], &r.cleaned_sha256[..12], cmp.before.summary.total, cmp.after.summary.total, cmp.removed_findings).into());
                            apply_analysis(&app, &cmp.after);
                            let mut notes = r.notes.clone();
                            notes.push(format!("Size: {} -> {} bytes", r.source_size_bytes, r.cleaned_size_bytes));
                            app.set_error_text(notes.join(" | ").into());
                        }
                        Err(err) => { app.set_error_text(format!("[{:?}] {}", err.code, err.message).into()); app.set_status_text("Timestamp cleaning failed.".into()); }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_clean_software(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." { app.set_error_text("Select a file first.".into()); return; }
            app.set_error_text("".into());
            app.set_status_text("Creating software-cleaned copy and re-analyzing...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = cleaning::clean_and_compare_with_options(&path, &cleaning::CleaningOptions { remove_all_metadata: false, remove_gps: false, remove_author: false, remove_timestamps: false, remove_software: true });
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(cmp) => {
                            let r = &cmp.cleaning;
                            let _ = history::save_analysis(&cmp.after);
                            app.set_status_text(format!("Software-cleaned copy: {} | SHA256 {} -> {} | findings: {} -> {} (removed: {})", r.cleaned_path, &r.source_sha256[..12], &r.cleaned_sha256[..12], cmp.before.summary.total, cmp.after.summary.total, cmp.removed_findings).into());
                            apply_analysis(&app, &cmp.after);
                            let mut notes = r.notes.clone();
                            notes.push(format!("Size: {} -> {} bytes", r.source_size_bytes, r.cleaned_size_bytes));
                            app.set_error_text(notes.join(" | ").into());
                        }
                        Err(err) => { app.set_error_text(format!("[{:?}] {}", err.code, err.message).into()); app.set_status_text("Software cleaning failed.".into()); }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_export_report(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Exporting JSON report...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = reporting::export_json_report(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(p) => app.set_status_text(format!("JSON report exported: {}", p).into()),
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("Report export failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_export_html(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Exporting HTML report...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = reporting::export_html_report(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(p) => app.set_status_text(format!("HTML report exported: {}", p).into()),
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("HTML report export failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_refresh_history(move || {
            let Some(app) = weak.upgrade() else { return; };
            let recent = history::load_recent(10);
            app.set_history_text(format_history(&recent).into());
            app.set_status_text(format!("History refreshed ({} entries).", recent.len()).into());
        });
    }

    {
        let weak = weak.clone();
        app.on_ai_explain(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Preparing AI explanation (metadata summary only)...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = file_info::analyze_file(&path).and_then(|r| ai::explain_result(&r));
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(text) => {
                            app.set_status_text("AI explanation ready (shown in warnings panel).".into());
                            app.set_error_text(text.into());
                        }
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("AI explanation unavailable.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_export_pdf(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Exporting PDF report...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = reporting::export_pdf_report(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(p) => app.set_status_text(format!("PDF report exported: {}", p).into()),
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("PDF report export failed.".into());
                        }
                    }
                });
            });
        });
    }

    {
        let weak = weak.clone();
        app.on_export_csv(move || {
            let Some(app) = weak.upgrade() else { return; };
            let path = app.get_selected_path().to_string();
            if path.is_empty() || path == "No file selected yet." {
                app.set_error_text("Select a file first.".into());
                return;
            }
            app.set_error_text("".into());
            app.set_status_text("Exporting CSV report...".into());
            let weak_for_thread = weak.clone();
            std::thread::spawn(move || {
                let result = reporting::export_csv_report(&path);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(app) = weak_for_thread.upgrade() else { return; };
                    match result {
                        Ok(p) => app.set_status_text(format!("CSV report exported: {}", p).into()),
                        Err(err) => {
                            app.set_error_text(format!("[{:?}] {}", err.code, err.message).into());
                            app.set_status_text("CSV report export failed.".into());
                        }
                    }
                });
            });
        });
    }

    app.run()
}

fn apply_file_info(app: &AppWindow, info: &FileInfo) {
    app.set_file_name(info.name.clone().into());
    app.set_file_type(info.mime_hint.clone().unwrap_or_else(|| info.extension.clone()).into());
    app.set_file_size(format_bytes(info.size_bytes).into());
    app.set_file_modified(info.modified_at.clone().unwrap_or_else(|| "Unknown".to_string()).into());
    app.set_file_created(info.created_at.clone().unwrap_or_else(|| "Unknown".to_string()).into());
    app.set_file_readonly((if info.readonly { "Yes" } else { "No" }).into());
}

fn clear_analysis(app: &AppWindow) {
    app.set_analysis_status("IDLE".into());
    app.set_file_hash("-".into());
    app.set_total_count(0);
    app.set_critical_count(0);
    app.set_high_count(0);
    app.set_medium_count(0);
    app.set_low_count(0);
    app.set_info_count(0);
    app.set_findings(ModelRc::new(VecModel::from(Vec::<FindingRow>::new())));
}

fn apply_analysis(app: &AppWindow, analysis: &AnalysisResult) {
    apply_file_info(app, &analysis.file);
    app.set_file_hash(analysis.source_sha256.clone().unwrap_or_else(|| "n/a".to_string()).into());
    app.set_analysis_status(format!("{:?}", analysis.status).to_uppercase().into());
    app.set_total_count(analysis.summary.total as i32);
    app.set_critical_count(analysis.summary.critical as i32);
    app.set_high_count(analysis.summary.high as i32);
    app.set_medium_count(analysis.summary.medium as i32);
    app.set_low_count(analysis.summary.low as i32);
    app.set_info_count(analysis.summary.info as i32);

    let rows: Vec<FindingRow> = analysis
        .findings
        .iter()
        .map(|f| FindingRow {
            risk: format!("{:?}", f.risk).to_uppercase().into(),
            category: f.category.clone().into(),
            label: f.label.clone().into(),
            value: f.value.clone().into(),
            source: f.source.clone().into(),
        })
        .collect();
    app.set_findings(ModelRc::new(VecModel::from(rows)));

    if !analysis.errors.is_empty() {
        app.set_error_text(analysis.errors.join(" | ").into());
    }
}

fn format_history(entries: &[history::HistoryEntry]) -> String {
    if entries.is_empty() {
        return "No local history yet.".to_string();
    }
    entries.iter().take(5).map(|e| {
        format!("{} | {} | {} | findings: {} (C:{} H:{})", e.analyzed_at.chars().take(19).collect::<String>(), e.name, e.status, e.total_findings, e.critical, e.high)
    }).collect::<Vec<_>>().join("\n")
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{:.1} {} ({} bytes)", value, units[unit], bytes)
}
