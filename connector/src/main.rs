// Sectigo Quantum Ready Connector.
//
// A web page cannot open a TCP connection, so the Quantum Ready page cannot reach hosts on a
// private network by itself. This app listens on the loopback address only and carries the
// bytes of the page's in-browser TLS engine to hosts this computer can reach. It accepts
// connections from the Quantum Ready page alone, forwards TLS ClientHello records and nothing
// else, and keeps nothing: the activity shown in the window lives in memory until it closes.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod discover;
mod server;

use std::sync::Arc;

#[tauri::command]
fn snapshot(state: tauri::State<'_, Arc<server::Shared>>) -> server::Snapshot {
    state.snapshot()
}

#[tauri::command]
fn clear(state: tauri::State<'_, Arc<server::Shared>>) {
    state.clear();
}

fn main() {
    let shared = Arc::new(server::Shared::new());
    let for_server = shared.clone();
    // The service runs on its own runtime so it never waits on the window.
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("the connector service could not start");
        rt.block_on(server::run(for_server));
    });
    tauri::Builder::default()
        .manage(shared)
        .invoke_handler(tauri::generate_handler![snapshot, clear])
        .run(tauri::generate_context!())
        .expect("the connector window could not start");
}
