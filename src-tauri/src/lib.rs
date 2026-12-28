mod commands;
mod error;
mod models;

use commands::file_info::{analyze_file, get_file_info};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![get_file_info, analyze_file])
        .run(tauri::generate_context!())
        .expect("error while running DataShadow");
}
