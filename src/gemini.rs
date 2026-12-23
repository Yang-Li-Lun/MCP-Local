mod oauth;
mod service;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use ngrok::prelude::{EndpointInfo, Scheme, TunnelBuilder};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    desktop_store::{Revision, Store, protect},
    developer_vm::{guard::GuardOwner, sessions::Sessions},
    filesystem::PrivateDirectory,
    monitor::Bus,
    security::{self, storage},
    security::{SharedRuntime, authority::Shared, channel::Mode},
    server::{Server, Workspace},
};

const FILE: &str = "gemini.dpapi";
const AUTO: &str = "gemini-autostart.json";

pub fn auto_connect(path: &Path) -> Result<bool> {
    let Some(dir) = storage::directory(path)? else {
        return Ok(false);
    };
    let Some(bytes) = storage::read(&dir, AUTO, 32)? else {
        return Ok(false);
    };
    ensure!(bytes.len() <= 32, "Gemini 自動連線設定無效。");
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn set_auto_connect(path: &Path, enabled: bool) -> Result<()> {
    let dir = PrivateDirectory::open(path, true)?.pin()?;
    storage::replace(&dir, AUTO, &serde_json::to_vec(&enabled)?)
}

pub fn domain(input: &str) -> Result<String> {
    let input = input.trim();
    let host = input
        .strip_prefix("https://")
        .unwrap_or(input)
        .trim_end_matches('/');
    let host = host.strip_suffix("/mcp").unwrap_or(host);
    let label = host
        .strip_suffix(".ngrok-free.dev")
        .or_else(|| host.strip_suffix(".ngrok-free.app"))
        .unwrap_or_default();
    ensure!(
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "請輸入 ngrok 免費網域（.ngrok-free.dev 或 .ngrok-free.app）。"
    );
    Ok(host.to_owned())
}

fn validate_token(token: &str) -> Result<()> {
    ensure!(
        (8..=4096).contains(&token.len()) && token.bytes().all(|c| c.is_ascii_graphic()),
        "請貼上 ngrok Authtoken 本身，不含指令。"
    );
    Ok(())
}

fn load(path: &Path) -> Result<Option<(String, Zeroizing<String>)>> {
    let Some(directory) = storage::directory(path)? else {
        return Ok(None);
    };
    let Some(mut bytes) = storage::read(&directory, FILE, 8192)? else {
        return Ok(None);
    };
    ensure!(bytes.len() <= 8192, "Gemini 設定過大。");
    let plain = Zeroizing::new(protect(&mut bytes, true)?);
    let (host, token) = std::str::from_utf8(&plain)?
        .split_once('\n')
        .context("Gemini 設定無效。")?;
    validate_token(token)?;
    Ok(Some((domain(host)?, Zeroizing::new(token.to_owned()))))
}

pub fn saved_domain(path: &Path) -> Result<Option<String>> {
    Ok(load(path)?.map(|(domain, _)| domain))
}

fn save(path: &Path, host: &str, token: &str) -> Result<()> {
    let directory = PrivateDirectory::open(path, true)?.pin()?;
    let mut bytes = Zeroizing::new(format!("{host}\n{token}").into_bytes());
    storage::replace(&directory, FILE, &protect(&mut bytes, false)?)
}

#[derive(Debug)]
pub struct NetworkFailure(pub crate::connection::RetryableFailure);

impl std::fmt::Display for NetworkFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ngrok 網路連線中斷。")
    }
}

impl std::error::Error for NetworkFailure {}

fn network_failure(stable_run: bool) -> anyhow::Error {
    NetworkFailure(crate::connection::RetryableFailure { stable_run }).into()
}

fn transient(error: &ngrok::session::ConnectError) -> bool {
    use ngrok::session::ConnectError;
    match error {
        ConnectError::Tcp(_) | ConnectError::Start(_) => true,
        ConnectError::Auth(rpc) | ConnectError::Rebind(rpc) => rpc_transport(rpc),
        _ => false,
    }
}

// ngrok RPC transport errors carry an underlying cause. Server rejections
// do not. Never use provider message text to decide whether to retry.
fn rpc_transport(error: &(dyn std::error::Error + 'static)) -> bool {
    error
        .source()
        .is_some_and(|cause| !cause.is::<serde_json::Error>())
}

async fn watch_heartbeat(
    mut pulses: tokio::sync::watch::Receiver<()>,
    limit: Duration,
) -> Result<()> {
    loop {
        match tokio::time::timeout(limit, pulses.changed()).await {
            Ok(Ok(())) => continue,
            // Allow the stream to report its specific close reason first.
            Ok(Err(_)) => tokio::time::sleep(limit).await,
            Err(_) => {}
        }
        return Err(network_failure(false));
    }
}

pub struct Connection {
    pub revision: Revision,
    pub mode: Mode,
    pub restart: bool,
    pub domain: String,
    auth: Arc<oauth::Auth>,
    cancel: CancellationToken,
    ready: mpsc::Receiver<()>,
    pub pending_token: Zeroizing<String>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

pub fn unpair(path: &Path, connection: Option<&Connection>) -> Result<()> {
    match connection {
        Some(conn) => conn.auth.revoke(),
        None => oauth::clear(path),
    }
}

fn open_pairing(
    path: &Path,
    snapshot: &crate::desktop_store::Snapshot,
    domain: &str,
) -> Result<Arc<oauth::Auth>> {
    let config = &snapshot.config;
    use sha2::{Digest, Sha256};
    let scope = Sha256::digest(serde_json::to_vec(&(
        &config.workspace,
        &config.reader.excluded_names,
        &config.reader.extensions,
        &config.reader.text_names,
    ))?);
    let auth = oauth::Auth::open(domain, path, scope.into())
        .context("無法讀取 Gemini 配對資料，請解除配對後重試。")?;

    Ok(auth)
}

pub fn saved_grant(
    path: &Path,
    snapshot: &crate::desktop_store::Snapshot,
    domain: &str,
) -> Result<Option<(String, Mode)>> {
    let auth = open_pairing(path, snapshot, domain)?;
    Ok(auth.client_id().map(|client| (client, auth.mode)))
}

pub fn change_offline(
    path: &Path,
    snapshot: &crate::desktop_store::Snapshot,
    domain: &str,
    client: &str,
    mode: Mode,
) -> Result<()> {
    open_pairing(path, snapshot, domain)?.set_mode(client, mode)
}

struct Channel(Shared);
impl Drop for Channel {
    fn drop(&mut self) {
        if let Ok(mut authority) = self.0.lock() {
            authority.close_gemini();
        }
    }
}

async fn build_server(
    config: crate::desktop_store::Config,
    mode: Mode,
    runtime: SharedRuntime,
    guard: Option<&GuardOwner>,
) -> Result<Server> {
    let reader = config.reader;
    let workspace = config.workspace;
    match mode {
        Mode::ReadOnly => Ok(Server::new(Workspace::new(reader, workspace)?, runtime)),
        Mode::HostControl => Server::host(reader, workspace, runtime),
        Mode::DeveloperControl => {
            let descriptor = guard.context("缺少 Gemini VM 清理程序。")?.descriptor()?;
            let sessions = Sessions::connect_workspace(&descriptor, &reader, &workspace).await?;
            Server::developer(reader, workspace, sessions, runtime)
        }
    }
}

impl Connection {
    pub fn client_id(&self) -> Option<String> {
        self.auth.client_id()
    }

    pub fn change_mode(&mut self, client: &str, mode: Mode) -> Result<()> {
        self.auth.set_mode(client, mode)?;
        self.restart = true;
        self.stop();
        Ok(())
    }

    pub fn start(
        path: PathBuf,
        snapshot: &crate::desktop_store::Snapshot,
        monitor: String,
        authority: Shared,
        domain: String,
        mut token: Zeroizing<String>,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let pending_token = token.clone();
        let remember = !token.is_empty();
        if !remember {
            let (saved, secret) = load(&path)?.context("請先輸入 ngrok Authtoken。")?;
            ensure!(saved == domain, "變更網域時請重新輸入 ngrok Authtoken。");
            token = secret;
        }
        validate_token(&token)?;
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let revision = snapshot.revision;
        let auth = open_pairing(&path, snapshot, &domain)?;
        let mode = auth.mode;
        if let Some(previous) = previous {
            ensure!(
                auth.client_id() == previous.client_id() && mode == previous.mode,
                "Gemini 配對已變更，請重新確認。"
            );
        }
        let login = auth.clone();
        let host = domain.clone();
        let (tx, ready) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("gemini".into())
            .spawn(move || {
                let store = Store { path };
                let snapshot = store.load()?.context("請先儲存共享資料夾。")?;
                ensure!(
                    snapshot.revision == revision,
                    "共享設定已變更，請重新載入。"
                );
                let mut guard = if mode == Mode::DeveloperControl {
                    Some(GuardOwner::spawn(
                        snapshot.config.reader.clone(),
                        snapshot.config.workspace.clone(),
                    )?)
                } else {
                    None
                };
                let result = (|| -> Result<()> {
                    let descriptor = authority
                        .lock()
                        .map_err(|_| anyhow::anyhow!("SECURITY_UNAVAILABLE"))?
                        .begin_gemini(mode)?;
                    let _channel = Channel(authority.clone());
                    let runtime = Arc::new(std::sync::Mutex::new(security::Runtime::attach(
                        store.path.clone(),
                        &descriptor,
                        mode,
                    )?));
                    drop(descriptor);
                    let bus = Bus::connect(monitor, false)?;
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()?;
                    let result = rt.block_on(async {
                        let pulse = runtime.clone();
                        let heartbeat = tokio::spawn(async move {
                            let mut timer = tokio::time::interval(Duration::from_millis(100));
                            timer.set_missed_tick_behavior(
                                tokio::time::MissedTickBehavior::Skip,
                            );
                            loop {
                                timer.tick().await;
                                let Ok(mut owner) = authority.lock() else {
                                    break;
                                };
                                owner.tick_gemini();
                                drop(owner);
                                let Ok(mut runtime) = pulse.lock() else { break };
                                runtime.heartbeat();
                            }
                        });
                        let server = build_server(
                            snapshot.config,
                            mode,
                            runtime.clone(),
                            guard.as_ref(),
                        )
                        .await?;
                        let router = oauth::routes(
                            login,
                            service::router(&host, server.clone(), runtime, mode, bus),
                        );
                        let mut requests = tokio::task::JoinSet::new();
                        let (pulse_tx, pulse_rx) = tokio::sync::watch::channel(());
                        let run = async {
                            let mut tunnel =
                                tokio::time::timeout(Duration::from_secs(45), async {
                                    let session = ngrok::Session::builder()
                                        .authtoken(token.as_str())
                                        .handle_heartbeat(move |latency: Option<Duration>| {
                                            if latency.is_some() {
                                                pulse_tx.send_replace(());
                                            }
                                            async { Ok(()) }
                                        })
                                        // Let the SDK reconnect immediately once. The desktop
                                        // owns subsequent waits and revalidates the saved grant.
                                        .reconnect_policy(|| {
                                            |_: &ngrok::session::ConnectError| None
                                        })
                                        .connect()
                                        .await
                                        .map_err(|error| {
                                            if transient(&error) {
                                                return network_failure(false);
                                            }
                                            anyhow::anyhow!(
                                                "ngrok 連線失敗，請檢查網路和 Authtoken。"
                                            )
                                        })?;
                                    session
                                        .http_endpoint()
                                        .scheme(Scheme::HTTPS)
                                        .domain(&host)
                                        .listen()
                                        .await
                                        .map_err(|error| {
                                            if rpc_transport(&error) {
                                                return network_failure(false);
                                            }
                                            anyhow::anyhow!(
                                                "ngrok 無法開啟網址，請確認網域歸屬及使用狀態。"
                                            )
                                        })
                                })
                                .await
                                .map_err(|_| network_failure(false))??;
                            ensure!(
                                tunnel.url().trim_end_matches('/') == format!("https://{host}"),
                                "ngrok 回報的網域不符。"
                            );
                            if remember {
                                save(&store.path, &host, &token)
                                    .context("無法保存 Gemini 設定。")?;
                            }
                            drop(token);
                            let _ = tx.send(());
                            let started = Instant::now();
                            let watchdog =
                                watch_heartbeat(pulse_rx, Duration::from_secs(75));
                            tokio::pin!(watchdog);
                            let slots = Arc::new(tokio::sync::Semaphore::new(32));
                            loop {
                                let permit = tokio::select! {
                                    result = &mut watchdog => return result,
                                    permit = slots.clone().acquire_owned() => permit?,
                                };
                                let incoming = tokio::select! {
                                    result = &mut watchdog => return result,
                                    incoming = tunnel.try_next() => incoming,
                                };
                                use ngrok::tunnel::AcceptError;
                                let conn = match incoming {
                                    Ok(Some(conn)) => conn,
                                    Err(AcceptError::Reconnect(err)) if !transient(&err) => {
                                        anyhow::bail!("ngrok 無法重新連線，請確認授權及網域。");
                                    }
                                    Ok(None)
                                    | Err(
                                        AcceptError::Transport(_) | AcceptError::Reconnect(_),
                                    ) => {
                                        return Err(network_failure(
                                            started.elapsed() >= Duration::from_secs(60),
                                        ));
                                    }
                                    Err(_) => {
                                        anyhow::bail!("ngrok 已關閉通道，請確認網域及授權。")
                                    }
                                };
                                let service = TowerToHyperService::new(router.clone());
                                while requests.try_join_next().is_some() {}
                                requests.spawn(async move {
                                    let _permit = permit;
                                    let mut http = hyper::server::conn::http1::Builder::new();
                                    http.max_buf_size(32 * 1024).keep_alive(false);
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(120),
                                        http.serve_connection(TokioIo::new(conn), service),
                                    )
                                    .await;
                                });
                            }
                        };
                        let outcome = tokio::select! {biased;
                            _=stop.cancelled()=>Ok(()),
                            result=run=>result
                        };
                        requests.shutdown().await;
                        heartbeat.abort();
                        let _ = heartbeat.await;
                        server.shutdown().await?;
                        outcome
                    });
                    rt.shutdown_timeout(Duration::from_secs(2));
                    result
                })();
                if let Some(guard) = &mut guard {
                    guard.close()?;
                }
                result
            })?;
        Ok(Self {
            revision,
            mode,
            restart: false,
            domain,
            auth,
            cancel,
            ready,
            pending_token,
            worker: Some(worker),
        })
    }

    pub fn connected(&mut self) -> bool {
        if self.ready.try_recv().is_ok() {
            self.pending_token = Zeroizing::default();
            return true;
        }
        false
    }
    pub fn paired(&self) -> bool {
        self.auth.paired()
    }
    pub fn pair(&self) -> Zeroizing<String> {
        self.auth.pair()
    }
    pub fn pending_reauthorization(&self) -> Option<String> {
        self.auth.pending_reauthorization()
    }
    pub fn approve_reauthorization(&self, id: &str) -> bool {
        self.auth.approve_reauthorization(id)
    }
    pub fn stop(&self) {
        self.cancel.cancel()
    }
    pub fn finished(&mut self) -> Option<Result<()>> {
        if !self.worker.as_ref()?.is_finished() {
            return None;
        }
        Some(
            self.worker
                .take()?
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("Gemini 連線異常終止。"))),
        )
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
