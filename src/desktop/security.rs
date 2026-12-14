use std::{
    cell::RefCell,
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use slint::{ComponentHandle, Model, ModelRc, SharedString, StandardListViewItem, VecModel};

use crate::{
    listing::hex,
    security::{
        audit::{Audit, Kind, Row},
        authority::{Authority, Effective, Shared},
        channel::Status,
        policy::{Policy, Risk, Rule, RuleKind, Snapshot, Store, Strategy},
    },
};

use super::{Desktop, SecurityRule, SecurityState};

const EVENT_KINDS: [(Kind, &str); 15] = [
    (Kind::PolicySaved, "政策已儲存"),
    (Kind::AuthorizationGranted, "限時授權（舊版）"),
    (Kind::AuthorizationRevoked, "撤銷授權（舊版）"),
    (Kind::AuthorizationExpired, "授權到期（舊版）"),
    (Kind::ChannelFailed, "本機通訊中斷"),
    (Kind::ChannelRecovered, "通訊已恢復"),
    (Kind::ResponseMasked, "回應已遮罩"),
    (Kind::ResponseBlocked, "回應已阻擋"),
    (Kind::ScanFailed, "檢查失敗"),
    (Kind::CommandDenied, "命令已拒絕"),
    (Kind::SessionStopped, "工作已停止"),
    (Kind::SessionStopFailed, "工作停止未確認"),
    (Kind::SyntheticTest, "合成測試"),
    (Kind::AuditCleared, "事件已清除"),
    (Kind::EventsLost, "事件遺失"),
];

const RISKS: [Risk; 3] = [Risk::Low, Risk::Medium, Risk::High];
const PAGE: usize = 100;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct Editor {
    store: Store,
    audit: Audit,
    authority: Shared,
    saved: Option<Snapshot>,
    rules: Rc<VecModel<SecurityRule>>,
    events: Vec<Row>,
    event_revision: Option<String>,
    event_page: Vec<usize>,
    kind: Option<Kind>,
    risk: Option<Risk>,
    offset: usize,
}

fn feedback(ui: &Desktop, text: impl ToString) {
    ui.global::<SecurityState>()
        .set_feedback(text.to_string().into());
}

fn rules_model(rules: &[Rule]) -> Vec<SecurityRule> {
    rules
        .iter()
        .map(|rule| SecurityRule {
            id: rule.id.as_str().into(),
            pattern: rule.pattern.as_str().into(),
            kind: i32::from(rule.kind == RuleKind::Literal),
            enabled: rule.enabled,
            risk: RISKS.iter().position(|risk| *risk == rule.risk).unwrap() as i32,
        })
        .collect()
}

fn label(row: &Row) -> SharedString {
    let kind = EVENT_KINDS
        .iter()
        .find(|(kind, _)| *kind == row.event.kind)
        .map_or("安全事件", |(_, label)| *label);
    let risk = match row.event.risk {
        Risk::Low => "低",
        Risk::Medium => "中",
        Risk::High => "高",
    };
    format!(
        "{}　{kind}　風險 {risk}　×{}",
        row.event.time, row.event.count
    )
    .into()
}

impl Editor {
    fn stored(&mut self, ui: &Desktop, snapshot: Snapshot) {
        let state = ui.global::<SecurityState>();
        let policy = &snapshot.policy;
        state.set_protection_enabled(policy.enabled && policy.response_guard);
        state.set_response_mode(i32::from(policy.strategy == Strategy::Block));
        self.rules.set_vec(rules_model(&policy.rules));
        self.saved = Some(snapshot);
        state.set_dirty(false);
        state.set_needs_reload(false);
        state.set_ready(true);
    }

    fn unverified(&mut self, ui: &Desktop) {
        self.saved = None;
        let state = ui.global::<SecurityState>();
        state.set_ready(false);
        state.set_dirty(false);
        state.set_needs_reload(true);
        state.set_protection_enabled(false);
    }

    fn reload(&mut self, ui: &Desktop) -> Result<()> {
        self.unverified(ui);
        let snapshot = self.store.load()?;
        self.read_events(ui)?;
        self.stored(ui, snapshot);
        Ok(())
    }

    fn draft(&self, ui: &Desktop) -> Result<Policy> {
        let state = ui.global::<SecurityState>();
        let mut policy = self
            .saved
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("請先重新載入設定。"))?
            .policy
            .clone();
        policy.strategy = if state.get_response_mode() == 1 {
            Strategy::Block
        } else {
            Strategy::Mask
        };
        policy.rules = self
            .rules
            .iter()
            .map(|rule| Rule {
                id: rule.id.to_string(),
                pattern: rule.pattern.to_string(),
                kind: if rule.kind == 1 {
                    RuleKind::Literal
                } else {
                    RuleKind::Builtin
                },
                enabled: rule.enabled,
                risk: RISKS[rule.risk.clamp(0, 2) as usize],
            })
            .collect();
        policy.validate()?;
        Ok(policy)
    }

    fn changed(&self, ui: &Desktop) {
        let state = ui.global::<SecurityState>();
        state.set_dirty(
            self.saved
                .as_ref()
                .is_some_and(|saved| self.draft(ui).map_or(true, |draft| draft != saved.policy)),
        );
        if !state.get_needs_reload() {
            feedback(ui, "");
        }
    }

    fn read_events(&mut self, ui: &Desktop) -> Result<()> {
        let state = ui.global::<SecurityState>();
        self.event_revision = None;
        self.event_page.clear();
        state.set_can_clear(false);
        state.set_events(ModelRc::default());
        state.set_event_detail("".into());
        state.set_has_previous(false);
        state.set_has_next(false);
        state.set_event_status("安全事件尚未驗證。".into());
        self.events = self.audit.load()?;
        self.event_revision = Some(self.events.last().map_or(ZERO, |row| &row.hash).into());
        let filtered: Vec<_> = self
            .events
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, row)| {
                self.kind.is_none_or(|kind| row.event.kind == kind)
                    && self.risk.is_none_or(|risk| row.event.risk == risk)
            })
            .map(|(index, _)| index)
            .collect();
        let total = filtered.len();
        self.offset = self.offset.min(total.saturating_sub(1) / PAGE * PAGE);
        let last = (self.offset + PAGE).min(total);
        self.event_page
            .extend_from_slice(&filtered[self.offset..last]);
        state.set_has_previous(self.offset > 0);
        state.set_has_next(last < total);
        state.set_can_clear(!self.events.is_empty());
        state.set_event_status(format!("{total} 筆 · 事件鏈已驗證").into());
        state.set_events(ModelRc::new(VecModel::from(
            self.event_page
                .iter()
                .map(|index| StandardListViewItem::from(label(&self.events[*index])))
                .collect::<Vec<_>>(),
        )));
        Ok(())
    }

    fn persist(&mut self, ui: &Desktop, policy: Policy) -> Result<Snapshot> {
        let view = ui.global::<SecurityState>();
        ensure!(!view.get_needs_reload(), "請先重新載入設定。");
        let saved = self
            .saved
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("請先重新載入設定。"))?;
        let outcome = self
            .authority
            .lock()
            .map_err(|_| anyhow::anyhow!("SECURITY_UNCONFIRMED"))?
            .save(policy, &saved.revision);
        if outcome.is_err() {
            match self.store.load() {
                Ok(current) => view.set_needs_reload(current.revision != saved.revision),
                Err(_) => self.unverified(ui),
            }
        }
        reflect(ui, &self.authority);
        outcome
    }
}

pub(super) fn bind(ui: &Desktop, directory: PathBuf) -> Shared {
    let rules = Rc::new(VecModel::default());
    let authority = Arc::new(Mutex::new(Authority::new(directory.clone())));
    let editor = Rc::new(RefCell::new(Editor {
        store: Store(directory.clone()),
        audit: Audit(directory),
        authority: authority.clone(),
        saved: None,
        rules: rules.clone(),
        events: Vec::new(),
        event_revision: None,
        event_page: Vec::new(),
        kind: None,
        risk: None,
        offset: 0,
    }));
    let state = ui.global::<SecurityState>();
    state.set_rules(ModelRc::from(rules));
    state.set_event_kinds(ModelRc::new(VecModel::from(
        std::iter::once("所有事件")
            .chain(EVENT_KINDS.iter().map(|(_, label)| *label))
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    )));
    if let Err(error) = editor.borrow_mut().reload(ui) {
        feedback(ui, error);
    }
    reflect(ui, &authority);
    macro_rules! action {
        ($callback:ident, |$editor:ident, $ui:ident $(,$param:ident)*| $body:block) => {{
            let weak = ui.as_weak();
            let shared = editor.clone();
            state.$callback(move |$($param),*| {
                let Some($ui) = weak.upgrade() else { return; };
                let Ok(mut state) = shared.try_borrow_mut() else { return; };
                let $editor = &mut *state;
                let result: Result<()> = (|| $body)();
                if let Err(error) = result { feedback(&$ui, error); }
            });
        }};
    }
    action!(on_changed, |editor, ui| {
        editor.changed(&ui);
        Ok(())
    });
    action!(on_save, |editor, ui| {
        let draft = editor.draft(&ui)?;
        if editor
            .saved
            .as_ref()
            .is_some_and(|saved| draft == saved.policy)
        {
            return Ok(());
        }
        let snapshot = editor.persist(&ui, draft)?;
        editor.stored(&ui, snapshot);
        editor.read_events(&ui)?;
        feedback(&ui, "變更已儲存。");
        Ok(())
    });
    action!(on_reload, |editor, ui| {
        editor.reload(&ui)?;
        feedback(&ui, "已載入儲存設定。");
        Ok(())
    });
    action!(on_recover, |editor, ui| {
        editor
            .authority
            .lock()
            .map_err(|_| anyhow::anyhow!("SECURITY_UNCONFIRMED"))?
            .recover()?;
        reflect(&ui, &editor.authority);
        editor.read_events(&ui)?;
        feedback(&ui, "已發佈復原狀態，等待執行層確認。");
        Ok(())
    });
    action!(on_toggle_protection, |editor, ui, enabled| {
        let view = ui.global::<SecurityState>();
        let mut policy = editor
            .saved
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("請先重新載入設定。"))?
            .policy
            .clone();
        let previous = policy.enabled && policy.response_guard;
        view.set_protection_enabled(previous);
        if previous == enabled {
            return Ok(());
        }
        policy.enabled = enabled;
        if enabled {
            policy.detector_enabled = true;
            policy.response_guard = true;
        }
        editor.saved = Some(editor.persist(&ui, policy)?);
        view.set_protection_enabled(enabled);
        editor.changed(&ui);
        editor.read_events(&ui)
    });
    action!(on_edit_rule, |editor, ui, index, field, value| {
        if let Some(mut rule) = editor.rules.row_data(index as usize) {
            match field {
                0 => rule.enabled = value == "1",
                1 => rule.id = value,
                2 => rule.kind = i32::from(value == "1"),
                3 => rule.pattern = value,
                4 => rule.risk = value.parse::<i32>().unwrap_or(0).clamp(0, 2),
                _ => return Ok(()),
            }
            editor.rules.set_row_data(index as usize, rule);
            editor.changed(&ui);
        }
        Ok(())
    });
    action!(on_add_rule, |editor, ui| {
        ensure!(editor.rules.row_count() < 32, "最多 32 筆規則。");
        let mut random = [0u8; 4];
        getrandom::fill(&mut random)?;
        editor.rules.push(SecurityRule {
            id: format!("custom_{}", hex(&random)).into(),
            kind: 1,
            enabled: true,
            ..Default::default()
        });
        editor.changed(&ui);
        Ok(())
    });
    action!(on_remove_rule, |editor, ui, index| {
        if editor.rules.row_count() > 1
            && editor
                .rules
                .row_data(index as usize)
                .is_some_and(|rule| rule.kind == 1)
        {
            editor.rules.remove(index as usize);
            editor.changed(&ui);
        }
        Ok(())
    });
    action!(on_filter_events, |editor, ui, kind, risk| {
        editor.kind = EVENT_KINDS.get((kind - 1) as usize).map(|entry| entry.0);
        editor.risk = RISKS.get((risk - 1) as usize).copied();
        editor.offset = 0;
        editor.read_events(&ui)
    });
    action!(on_select_event, |editor, ui, index| {
        let detail = editor
            .event_page
            .get(index as usize)
            .and_then(|index| editor.events.get(*index))
            .map(serde_json::to_string_pretty)
            .transpose()?
            .unwrap_or_default();
        ui.global::<SecurityState>().set_event_detail(detail.into());
        Ok(())
    });
    action!(on_page_events, |editor, ui, step| {
        editor.offset = if step < 0 {
            editor.offset.saturating_sub(PAGE)
        } else {
            editor.offset + PAGE
        };
        editor.read_events(&ui)
    });
    action!(on_clear_events, |editor, ui| {
        let revision = editor
            .event_revision
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("請先驗證安全事件。"))?;
        editor.audit.clear(
            revision,
            &ui.global::<SecurityState>().get_clear_confirmation(),
        )?;
        ui.global::<SecurityState>()
            .set_clear_confirmation("".into());
        editor.offset = 0;
        editor.read_events(&ui)?;
        feedback(&ui, "已清除安全事件並保留清除紀錄。");
        Ok(())
    });
    action!(on_export_events, |editor, ui| {
        let bytes = serde_json::to_vec_pretty(&editor.audit.export()?)?;
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("security-audit.json")
            .add_filter("JSON", &["json"])
            .save_file()
        {
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            feedback(&ui, "已匯出安全事件。");
        }
        Ok(())
    });
    authority
}

pub(super) fn reflect(ui: &Desktop, authority: &Shared) {
    let Ok(authority) = authority.try_lock() else {
        return;
    };
    let view = authority.view();
    drop(authority);
    let state = ui.global::<SecurityState>();
    state.set_effective(
        match view.effective {
            Effective::NoClient => "等待 MCP 連線",
            Effective::Waiting if view.reports.iter().any(|r| r.status == Status::Attaching) => {
                "等待連線確認"
            }
            Effective::Waiting => "等待政策確認",
            Effective::Confirmed => "MCP 已連線",
            Effective::Fault => "本機安全通訊異常",
        }
        .into(),
    );
    state.set_can_recover(view.can_recover);
}
