use tauri::{
  menu::{AboutMetadata, Menu, MenuItemBuilder, PredefinedMenuItem, Submenu},
  AppHandle,
};

pub fn build_menu(app: &AppHandle) -> Result<Menu<tauri::Wry>, tauri::Error> {
  // ── App submenu (macOS: first submenu becomes the application menu) ──
  let about_metadata = AboutMetadata {
    name: Some("JustFixIt".into()),
    version: Some(env!("CARGO_PKG_VERSION").into()),
    copyright: Some("© 2026 JustFixIt.AI".into()),
    website: Some("https://justfixit.ai".into()),
    website_label: Some("justfixit.ai".into()),
    ..Default::default()
  };

  // Cmd+Q is a standard macOS quit shortcut and SHOULD quit — earlier in
  // this investigation we tried making it hide-to-tray instead, which was
  // the wrong call (nonstandard, surprising, and inaccessible to anyone
  // relying on the expected shortcut). What actually needed fixing was
  // that the app could disappear with zero logging, not that it disappeared
  // at all.
  //
  // Still avoiding PredefinedMenuItem::quit though: on macOS that's native
  // NSApplication terminate: chrome, and tao does not reliably emit
  // RunEvent::ExitRequested for it (tauri-apps/tauri#9198), so it's not a
  // dependable place to log from. A custom id routes through our own
  // on_menu_event instead, which logs then calls app.exit(0) directly —
  // same real-quit outcome, but now attributable in the log.
  //
  // id MUST differ from the tray's "quit" item: Tauri's on_menu_event
  // handlers are not scoped per-menu — every registered handler
  // (Builder::on_menu_event here AND TrayIconBuilder::on_menu_event in
  // tray.rs) receives EVERY menu event app-wide and filters by id string
  // alone. Reusing "quit" for both made a single Cmd+Q fire both handlers
  // in the same instant — verified live before this fix.
  let quit_item = MenuItemBuilder::with_id("menu_quit", "Quit JustFixIt")
    .accelerator("CmdOrCtrl+Q")
    .build(app)?;

  // Both refresh paths run on their own — the updater every four hours, the fix
  // catalog at startup — and both used to do it invisibly, so there was no way
  // to ask "am I current?" and no way to answer it. These are the entry points
  // for asking. They do not replace the automatic behaviour, they expose it.
  //
  // "Check for Updates…" appears twice on purpose: in the application menu,
  // where macOS convention puts it and where a Mac user looks first, and under
  // File, which is where it was looked for. Tauri is happy to have the same id
  // on two items; both route to the one handler.
  let check_updates_app =
    MenuItemBuilder::with_id("check_updates", "Check for Updates…").build(app)?;
  let check_updates_file =
    MenuItemBuilder::with_id("check_updates", "Check for Updates…").build(app)?;
  let update_catalog =
    MenuItemBuilder::with_id("update_catalog", "Update Fix Catalog").build(app)?;

  let app_submenu = Submenu::with_items(
    app,
    "JustFixIt",
    true,
    &[
      &PredefinedMenuItem::about(app, Some("About JustFixIt"), Some(about_metadata))?,
      &PredefinedMenuItem::separator(app)?,
      &check_updates_app,
      &PredefinedMenuItem::separator(app)?,
      &PredefinedMenuItem::services(app, None)?,
      &PredefinedMenuItem::separator(app)?,
      &PredefinedMenuItem::hide(app, None)?,
      &PredefinedMenuItem::hide_others(app, None)?,
      &PredefinedMenuItem::show_all(app, None)?,
      &PredefinedMenuItem::separator(app)?,
      &quit_item,
    ],
  )?;

  // ── File submenu ──
  let file_submenu = Submenu::with_items(
    app,
    "File",
    true,
    &[
      &check_updates_file,
      &update_catalog,
      &PredefinedMenuItem::separator(app)?,
      &PredefinedMenuItem::close_window(app, None)?,
    ],
  )?;

  // ── Edit submenu ──
  let edit_submenu = Submenu::with_items(
    app,
    "Edit",
    true,
    &[
      &PredefinedMenuItem::undo(app, None)?,
      &PredefinedMenuItem::redo(app, None)?,
      &PredefinedMenuItem::separator(app)?,
      &PredefinedMenuItem::cut(app, None)?,
      &PredefinedMenuItem::copy(app, None)?,
      &PredefinedMenuItem::paste(app, None)?,
      &PredefinedMenuItem::select_all(app, None)?,
    ],
  )?;

  // ── Window submenu ──
  let window_submenu = Submenu::with_items(
    app,
    "Window",
    true,
    &[
      &PredefinedMenuItem::minimize(app, None)?,
      &PredefinedMenuItem::maximize(app, None)?,
      &PredefinedMenuItem::separator(app)?,
      &PredefinedMenuItem::fullscreen(app, None)?,
      &PredefinedMenuItem::separator(app)?,
    ],
  )?;

  // ── Help submenu ──
  let support_item = MenuItemBuilder::with_id("support", "JustFixIt Support").build(app)?;

  let help_submenu = Submenu::with_items(app, "Help", true, &[&support_item])?;

  let menu = Menu::with_items(
    app,
    &[
      &app_submenu,
      &file_submenu,
      &edit_submenu,
      &window_submenu,
      &help_submenu,
    ],
  )?;

  Ok(menu)
}
