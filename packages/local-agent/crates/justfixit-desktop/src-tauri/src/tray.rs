use tauri::{
  image::Image,
  menu::{MenuBuilder, MenuItemBuilder},
  tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
  AppHandle, Emitter, Manager,
};

pub fn setup_tray(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
  let scan_now = MenuItemBuilder::with_id("scan_now", "Scan Now").build(app)?;
  let open_app = MenuItemBuilder::with_id("open_app", "Open JustFixIt").build(app)?;
  let quit = MenuItemBuilder::with_id("quit", "Quit").build(app)?;

  let menu = MenuBuilder::new(app)
    .item(&scan_now)
    .item(&open_app)
    .separator()
    .item(&quit)
    .build()?;

  let icon = Image::from_bytes(include_bytes!("../icons/tray-green.png"))?;

  let _tray = TrayIconBuilder::new()
    .icon(icon)
    .menu(&menu)
    .tooltip("JustFixIt — System Healthy")
    .show_menu_on_left_click(false)
    .on_tray_icon_event(|tray, event| {
      if let TrayIconEvent::Click {
        button: MouseButton::Left,
        button_state: MouseButtonState::Up,
        ..
      } = event
      {
        let app = tray.app_handle();
        if let Some(window) = app.get_webview_window("main") {
          let _ = window.show();
          let _ = window.set_focus();
        }
      }
    })
    .on_menu_event(|app, event| match event.id().as_ref() {
      "quit" => {
        log::warn!("app exiting now (tray Quit item)");
        app.exit(0);
      }
      "scan_now" => {
        if let Some(window) = app.get_webview_window("main") {
          let _ = window.show();
          let _ = window.set_focus();
        }
        if !app.state::<crate::kid_mode::KidModeState>().0.is_locked() {
          // Emit a typed Tauri event consumed by App.svelte (replaces dead window.__justfixit_check_now).
          let _ = app.emit("tray:scan-now", ());
        }
      }
      "open_app" => {
        if let Some(window) = app.get_webview_window("main") {
          let _ = window.show();
          let _ = window.set_focus();
        }
      }
      _ => {}
    })
    .build(app)?;

  Ok(())
}
