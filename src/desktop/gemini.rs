use super::{Desktop, History, State, Status};
use crate::gemini::{Connection, domain, saved_domain};
use crate::security::channel::Mode;
use anyhow::{Result, ensure};
use slint::ComponentHandle;
use std::{cell::RefCell, rc::Rc};
use zeroize::Zeroizing;

pub(super) fn should_start(ui: &Desktop, requested: bool) -> bool {
    ui.get_gemini_saved() && (requested || ui.get_gemini_auto())
}

fn start(ui: &Desktop, state: &mut State, history: &History) -> Result<()> {
    ensure!(
        !ui.get_busy() && !state.load_failed,
        "請先確認一般設定已載入。"
    );
    ensure!(
        !state.has_local_changes(ui),
        "請先儲存共享資料夾與一般設定，再啟動 Gemini。"
    );
    let snapshot = state
        .saved
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("請先儲存共享資料夾。"))?;
    let host = domain(&ui.get_gemini_domain())?;
    let token = Zeroizing::new(ui.get_gemini_token().trim().to_owned());
    state.gemini = Some(Connection::start(
        state.store.path.clone(),
        snapshot,
        history.bus.name().into(),
        state.authority.clone(),
        host.clone(),
        token,
    )?);
    let connection = state.gemini.as_ref().unwrap();
    reflect_mode(ui, connection.mode, connection.paired());
    ui.set_gemini_domain(host.into());
    ui.set_gemini_token("".into());
    ui.set_gemini_active(true);
    ui.set_gemini_status("正在連線至 ngrok…".into());
    Ok(())
}

fn reflect_mode(ui: &Desktop, mode: Mode, paired: bool) {
    let index = match mode {
        Mode::ReadOnly => 0,
        Mode::DeveloperControl => 1,
        Mode::HostControl => 2,
    };
    ui.set_gemini_paired(paired);
    ui.set_gemini_mode(index);
    ui.set_gemini_draft(index);
}

fn reload_mode(ui: &Desktop, state: &State) {
    let grant = state.saved.as_ref().and_then(|snap| {
        crate::gemini::saved_grant(&state.store.path, snap, &ui.get_gemini_domain())
            .ok()
            .flatten()
    });
    reflect_mode(
        ui,
        grant.as_ref().map_or(Mode::ReadOnly, |g| g.1),
        grant.is_some(),
    );
}

fn apply_mode(ui: &Desktop, state: &RefCell<State>) -> Result<()> {
    let mode = match ui.get_gemini_draft() {
        0 => Mode::ReadOnly,
        1 => Mode::DeveloperControl,
        2 => Mode::HostControl,
        _ => anyhow::bail!("無效模式"),
    };
    let (mut config, client, previous, revision) = {
        let state = state.borrow();
        let config = state.connection_config(ui)?;
        let snapshot = state
            .saved
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("請先儲存設定。"))?;
        let grant = if let Some(conn) = &state.gemini {
            ensure!(ui.get_gemini_ready(), "請等候連線完成。");
            conn.client_id().map(|id| (id, conn.mode))
        } else {
            crate::gemini::saved_grant(&state.store.path, snapshot, &ui.get_gemini_domain())?
        };
        let (client, previous) = grant.ok_or_else(|| anyhow::anyhow!("請先完成 Gemini 配對。"))?;
        (config, client, previous, snapshot.revision)
    };
    if mode == previous {
        return Ok(());
    }
    config.access_mode = mode;
    if !super::confirm_mode_change(&config, previous, |message| {
        super::confirm_warning(
            ui,
            "變更 Gemini 權限",
            &format!("現有 Gemini 配對將取得新權限，日後自動連線也會沿用。\n\n{message}"),
        )
    }) {
        ui.set_gemini_draft(ui.get_gemini_mode());
        return Ok(());
    }
    let mut state = state.borrow_mut();
    ensure!(
        state.revision() == Some(revision)
            && state.store.load()?.is_some_and(|s| s.revision == revision),
        "設定已變更，請重新確認。"
    );
    if let Some(conn) = &mut state.gemini {
        conn.change_mode(&client, mode)?;
        ui.set_gemini_ready(false);
        ui.set_gemini_status("正在切換 Gemini 權限…".into());
    } else {
        crate::gemini::change_offline(
            &state.store.path,
            state.saved.as_ref().unwrap(),
            &ui.get_gemini_domain(),
            &client,
            mode,
        )?;
        ui.set_gemini_status("已儲存權限，下次連線套用。".into());
    }
    reflect_mode(ui, mode, true);
    Ok(())
}

pub(super) fn bind(ui: &Desktop, state: &Rc<RefCell<State>>, history: &Rc<RefCell<History>>) {
    {
        let weak = ui.as_weak();
        let state = state.clone();
        ui.on_apply_gemini_mode(move || {
            let Some(ui) = weak.upgrade() else { return };
            if let Err(error) = apply_mode(&ui, &state) {
                ui.set_diagnostic(error.to_string().into());
            }
        });
    }
    {
        let weak = ui.as_weak();
        let state = state.clone();
        ui.on_unpair_gemini(move || {
            let Some(ui) = weak.upgrade() else { return };
            if !super::confirm_warning(
                &ui,
                "解除 Gemini 配對",
                "要撤銷 Gemini 的所有授權嗎？下次需重新配對。ngrok 金鑰與 ChatGPT 設定會保留。",
            ) {
                return;
            }
            let state = state.borrow();
            if crate::gemini::unpair(&state.store.path, state.gemini.as_ref()).is_err() {
                ui.set_gemini_note("解除配對失敗，請先停止 Gemini。".into());
                return;
            }
            if let Some(conn) = &state.gemini {
                conn.stop();
                ui.set_gemini_ready(false);
            }
            reflect_mode(&ui, Mode::ReadOnly, false);
            ui.set_gemini_status("已解除配對".into());
            ui.set_gemini_note("".into());
        });
    }
    let path = state.borrow().store.path.clone();
    match crate::gemini::auto_connect(&path) {
        Ok(enabled) => ui.set_gemini_auto(enabled),
        Err(_) => ui.set_gemini_status("無法讀取 Gemini 自動連線設定。".into()),
    }
    let weak = ui.as_weak();
    ui.on_set_gemini_auto(move |enabled| {
        if let Some(ui) = weak.upgrade()
            && crate::gemini::set_auto_connect(&path, enabled).is_err()
        {
            ui.set_gemini_auto(!enabled);
            ui.set_gemini_note("無法儲存 Gemini 自動連線設定。".into());
        }
    });
    match saved_domain(&state.borrow().store.path) {
        Ok(Some(host)) => {
            ui.set_gemini_domain(host.into());
            ui.set_gemini_saved(true);
            reload_mode(ui, &state.borrow());
        }
        Ok(None) => {}
        Err(_) => ui.set_gemini_status("無法載入 Gemini 設定，請重新輸入網域和 Authtoken。".into()),
    }
    {
        let weak = ui.as_weak();
        let state = state.clone();
        let history = history.clone();
        ui.on_toggle_gemini(move || {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_gemini_note("".into());
            let mut state = state.borrow_mut();
            if let Some(connection) = &mut state.gemini {
                connection.restart = false;
                connection.stop();
                ui.set_gemini_ready(false);
                ui.set_gemini_status("停止中…".into());
            } else if let Err(error) = start(&ui, &mut state, &history.borrow()) {
                ui.set_gemini_status(error.to_string().into());
            }
        });
    }
    let weak = ui.as_weak();
    let state = state.clone();
    ui.on_copy_gemini(move |pair| {
        let Some(ui) = weak.upgrade() else { return };
        let state = state.borrow();
        let Some(conn) = &state.gemini else { return };
        let text = if pair {
            conn.pair()
        } else {
            Zeroizing::new(format!("https://{}/mcp", conn.domain))
        };
        let result =
            arboard::Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text.as_str()));
        ui.set_gemini_note(
            if result.is_err() {
                "無法複製，請重試。"
            } else if pair {
                "已複製一次性配對碼，請在 5 分鐘內貼到授權頁。"
            } else {
                "已複製 MCP 伺服器網址。"
            }
            .into(),
        );
    });
}

pub(super) fn poll(ui: &Desktop, state: &mut State, history: &RefCell<History>) -> bool {
    let revision = state.revision();
    let Some(conn) = state.gemini.as_mut() else {
        return false;
    };
    let changed = Some(conn.revision) != revision;
    if changed {
        conn.stop();
    }
    if let Some(result) = conn.finished() {
        let restart = conn.restart && !changed && result.is_ok();
        state.gemini = None;
        reload_mode(ui, state);
        ui.set_gemini_ready(false);
        ui.set_gemini_active(false);
        ui.set_gemini_note("".into());
        ui.set_gemini_status(match result {
            Err(error) => error.to_string().into(),
            Ok(()) if changed => "一般設定已變更，請重新啟動 Gemini。".into(),
            Ok(()) => "已停止".into(),
        });
        if restart && let Err(error) = start(ui, state, &history.borrow()) {
            ui.set_gemini_status(error.to_string().into());
        }
        let mut history = history.borrow_mut();
        let updated = history.poll();
        return history.retire_pending(Status::Disconnected, "Gemini 連線已結束。", Some(true))
            || updated;
    }
    let connected = conn.connected();
    if connected {
        ui.set_gemini_ready(true);
        ui.set_gemini_saved(true);
        ui.set_gemini_status("通道已開啟。請在 Gemini 新增網址，再依授權頁提示配對。".into());
    }
    if ui.get_gemini_ready()
        && conn.paired()
        && (connected || !ui.get_gemini_paired())
    {
        reflect_mode(ui, conn.mode, true);
        ui.set_gemini_status(
            match conn.mode {
                Mode::ReadOnly => "已配對 · 唯讀",
                Mode::DeveloperControl => "已配對 · 開發控制",
                Mode::HostControl => "已配對 · 主機控制",
            }
            .into(),
        );
        ui.set_gemini_note("".into());
    }
    false
}
