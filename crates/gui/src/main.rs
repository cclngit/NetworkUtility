#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod table;

use gpui_kit::*;

fn main() {
    // `ssh` rappelle ce programme pour obtenir le mot de passe : répondre sans ouvrir de fenêtre.
    if let Some(code) = netutil_core::ssh::askpass() {
        std::process::exit(code.into());
    }
    let runtime = tokio::runtime::Runtime::new().expect("démarrage de Tokio");
    let handle = runtime.handle().clone();
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
            let bounds = Bounds::centered(None, size(px(1280.), px(800.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(960.), px(600.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("NetworkUtility".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| app::NetApp::new(handle, window, cx))
            })
            .detach_and_log_err(cx);
            cx.activate(true);
        });
    runtime.shutdown_background();
}
