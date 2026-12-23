use super::{PrivateDirectory, protect, storage};
use crate::security::channel::Mode;
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};
use url::Url;
use zeroize::Zeroizing;

type Shared = Arc<Auth>;
type Reply = Result<Response, (StatusCode, Json<Value>)>;

pub(super) struct Auth {
    base: String,
    path: PathBuf,
    scope: [u8; 32],
    data: Mutex<Data>,
    pub(super) mode: Mode,
}

#[derive(Default)]
struct Data {
    clients: HashMap<String, Client>,
    pin: Option<(String, Instant)>,
    reauthorization: Option<Reauthorization>,
    code: Option<(String, Authorization, Instant)>,
    session: Option<Session>,
}

struct Reauthorization {
    id: String,
    request: Authorization,
    created: Instant,
    approved: bool,
}

impl Reauthorization {
    fn current(&self) -> bool {
        self.created.elapsed() < Duration::from_secs(300)
    }
}

#[derive(Serialize, Deserialize)]
struct Client {
    redirects: Vec<String>,
    secret: Option<String>,
    method: String,
    #[serde(skip, default = "Instant::now")]
    created: Instant,
}

#[derive(Clone, Serialize, Deserialize)]
struct Session {
    #[serde(default)]
    mode: Mode,
    client: String,
    access: [u8; 32],
    refresh: [u8; 32],
    issued: SystemTime,
}

const FILE: &str = "gemini-pairing-v1.dpapi";
const REVOKED: &[u8] = b"revoked";

#[derive(Serialize, Deserialize)]
struct Pairing<C = Client, S = Session> {
    base: String,
    scope: [u8; 32],
    client: C,
    session: S,
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub(super) fn clear(path: &Path) -> anyhow::Result<()> {
    let dir = PrivateDirectory::open(path, true)?.pin()?;
    storage::replace(&dir, FILE, REVOKED)
}

fn random() -> String {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).expect("Windows RNG");
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Auth {
    pub(super) fn open(domain: &str, path: &Path, scope: [u8; 32]) -> anyhow::Result<Shared> {
        let base = format!("https://{domain}");
        let mut data = Data::default();
        if let Some(dir) = storage::directory(path)?
            && let Some(mut bytes) = storage::read(&dir, FILE, 32768)?
            && bytes != REVOKED
        {
            anyhow::ensure!(bytes.len() <= 32768, "配對資料過大。");
            let plain = Zeroizing::new(protect(&mut bytes, true)?);
            let pairing: Pairing = serde_json::from_slice(&plain)?;
            if pairing.base == base && pairing.scope == scope {
                data.clients
                    .insert(pairing.session.client.clone(), pairing.client);
                data.session = Some(pairing.session);
            }
        }
        Ok(Arc::new(Self {
            base,
            path: path.to_owned(),
            scope,
            mode: data.session.as_ref().map_or(Mode::ReadOnly, |s| s.mode),
            data: Mutex::new(data),
        }))
    }

    fn persist(&self, client: &Client, session: &Session) -> anyhow::Result<()> {
        let mut bytes = Zeroizing::new(serde_json::to_vec(&Pairing {
            base: self.base.clone(),
            scope: self.scope,
            client,
            session,
        })?);
        let sealed = protect(&mut bytes, false)?;
        anyhow::ensure!(sealed.len() <= 32768, "配對資料過大。");
        let dir = PrivateDirectory::open(&self.path, true)?.pin()?;
        storage::replace(&dir, FILE, &sealed)
    }

    pub(super) fn client_id(&self) -> Option<String> {
        self.data
            .lock()
            .unwrap()
            .session
            .as_ref()
            .map(|s| s.client.clone())
    }

    // Only the local desktop may change the approved client's mode. Retire the
    // old session in memory before switching the server and its signed channel.
    pub(super) fn set_mode(&self, client: &str, mode: Mode) -> anyhow::Result<()> {
        let mut data = self.data.lock().unwrap();
        let mut session = data
            .session
            .clone()
            .filter(|s| s.client == client)
            .ok_or_else(|| anyhow::anyhow!("Gemini 配對已變更，請重新確認。"))?;
        session.mode = mode;
        self.persist(&data.clients[client], &session)?;
        *data = Data::default();
        Ok(())
    }

    pub(super) fn revoke(&self) -> anyhow::Result<()> {
        let mut data = self.data.lock().unwrap();
        clear(&self.path)?;
        *data = Data::default();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn simulate_inactivity(&self, days: u64) {
        let mut data = self.data.lock().unwrap();
        data.session.as_mut().unwrap().issued =
            SystemTime::now() - Duration::from_secs(days * 86400);
        let session = data.session.as_ref().unwrap();
        self.persist(&data.clients[&session.client], session)
            .unwrap();
    }

    pub(super) fn pair(&self) -> Zeroizing<String> {
        let pin = Zeroizing::new(random()[..16].to_owned());
        self.data.lock().unwrap().pin = Some((pin.to_string(), Instant::now()));
        pin
    }

    pub(super) fn pending_reauthorization(&self) -> Option<String> {
        self.data
            .lock()
            .unwrap()
            .reauthorization
            .as_ref()
            .filter(|pending| pending.current() && !pending.approved)
            .map(|pending| pending.id.clone())
    }

    pub(super) fn approve_reauthorization(&self, id: &str) -> bool {
        let mut data = self.data.lock().unwrap();
        let Some(pending) = data.reauthorization.as_mut() else {
            return false;
        };
        if pending.id != id || !pending.current() || pending.approved {
            return false;
        }
        pending.approved = true;
        true
    }

    pub(super) fn paired(&self) -> bool {
        self.data.lock().unwrap().session.is_some()
    }

    fn resource(&self, value: Option<&str>) -> bool {
        value.is_none_or(|v| v == format!("{}/mcp", self.base))
    }
}

fn invalid(name: &str) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":name})))
}

// Only accept Google's documented HTTPS callbacks. Bind the exact URI to
// the client at registration and to the code at consent.
fn google_callback(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let mut parts = rest.split('/');
    matches!(
        parts.next(),
        Some(
            "oauth-redirect.googleusercontent.com"
                | "oauth-redirect-sandbox.googleusercontent.com"
                | "oauth-redirect-test.googleusercontent.com"
        )
    ) && matches!(parts.next(), Some("r" | "a"))
        && parts.next().is_some_and(|s| {
            (1..=512).contains(&s.len())
                && s != "."
                && s != ".."
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
        && parts.next().is_none()
}

#[derive(Deserialize)]
struct Registration {
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
}

async fn register(State(auth): State<Shared>, Json(form): Json<Registration>) -> Reply {
    if auth.mode != Mode::ReadOnly {
        return Err(invalid("access_denied"));
    }
    if !(1..=12).contains(&form.redirect_uris.len())
        || !form.redirect_uris.iter().all(|s| google_callback(s))
    {
        return Err(invalid("invalid_redirect_uri"));
    }
    let method = form
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_basic".into());
    let secret = match method.as_str() {
        "none" => None,
        "client_secret_post" | "client_secret_basic" => Some(random()),
        _ => return Err(invalid("invalid_client_metadata")),
    };
    let mut data = auth.data.lock().unwrap();
    let current = data.session.as_ref().map(|s| s.client.clone());
    data.clients.retain(|id, c| {
        Some(id) == current.as_ref() || c.created.elapsed() < Duration::from_secs(1800)
    });
    if data.clients.len() >= 128 {
        return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
    }
    let id = random();
    let mut result = json!({"client_id":id,"redirect_uris":form.redirect_uris,"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":method,"scope":"mcp"});
    if let Some(value) = &secret {
        result["client_secret"] = json!(value);
        result["client_secret_expires_at"] = json!(0);
    }
    data.clients.insert(
        id,
        Client {
            redirects: form.redirect_uris,
            secret,
            method,
            created: Instant::now(),
        },
    );
    Ok((StatusCode::CREATED, Json(result)).into_response())
}

#[derive(Deserialize, PartialEq)]
struct Authorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
    resource: Option<String>,
    scope: Option<String>,
}

fn valid(auth: &Auth, data: &Data, q: &Authorization) -> bool {
    (auth.mode == Mode::ReadOnly
        || (auth.mode == Mode::HostControl
            && data
                .session
                .as_ref()
                .is_some_and(|s| s.client == q.client_id)))
        && q.response_type == "code"
        && !q.state.is_empty()
        && q.state.len() <= 4096
        && q.code_challenge_method == "S256"
        && URL_SAFE_NO_PAD
            .decode(&q.code_challenge)
            .is_ok_and(|v| v.len() == 32)
        && auth.resource(q.resource.as_deref())
        && q.scope
            .as_deref()
            .is_none_or(|s| s.is_empty() || s == "mcp")
        && data
            .clients
            .get(&q.client_id)
            .is_some_and(|c| c.redirects.contains(&q.redirect_uri))
}

async fn authorize(State(auth): State<Shared>, Query(q): Query<Authorization>) -> Reply {
    let mut data = auth.data.lock().unwrap();
    if !valid(&auth, &data, &q) {
        return Err(invalid("invalid_request"));
    }
    if auth.mode == Mode::HostControl {
        let pending = Reauthorization {
            id: random(),
            request: q,
            created: Instant::now(),
            approved: false,
        };
        let page = reauthorization_page(&pending.id, "");
        data.reauthorization = Some(pending);
        return Ok(page.into_response());
    }
    Ok(authorization_page(
        "授權 Gemini 唯讀存取",
        "同意後，Gemini 可讀取這台電腦上 MCP-Local 已授權的所有共享資料夾。",
        r#"<p>請確認這是你從 Gemini 發起的連線。在 MCP-Local 按「複製配對碼」，於 5 分鐘內貼到下方。請勿輸入 API 金鑰或 ngrok Authtoken。</p>
<form method="post"><input type="password" name="pin" placeholder="一次性配對碼" required autocomplete="off" maxlength="16"><br><button>同意並連線</button></form>"#,
    ).into_response())
}

fn authorization_page(title: &str, description: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MCP-Local · Gemini</title>
<style>body{{font:17px/1.7 system-ui;max-width:28em;margin:10vh auto;padding:24px;color:#192b3b}}input,button{{font:inherit;padding:10px;border:1px solid #789;border-radius:6px}}button{{color:white;background:#1756a3;margin-top:12px}}</style>
<h1>{title}</h1><p>{description}重新啟動後仍保留授權。若要撤銷，請在 MCP-Local 按「解除配對」。</p>
{body}</html>"#
    ))
}

fn reauthorization_page(id: &str, status: &str) -> Html<String> {
    let short = &id[..8];
    authorization_page(
        "重新授權 Gemini 主機控制",
        "同意後，既有的 Gemini 連接器可繼續以目前 Windows 使用者身分執行主機命令，無 Windows Sandbox 隔離。",
        &format!(
            r#"<p>請在 MCP-Local 的 Gemini 設定按「核准重新授權」，確認視窗顯示的短碼是 <strong>{short}</strong>。在桌面核准後，回到此頁繼續連線。</p>
{status}<form method="post"><input type="hidden" name="reauthorization" value="{id}"><button>繼續連線</button></form>"#
        ),
    )
}

#[derive(Deserialize)]
struct Consent {
    pin: Option<String>,
    reauthorization: Option<String>,
}

async fn consent(
    State(auth): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<Authorization>,
    Form(form): Form<Consent>,
) -> Reply {
    let mut data = auth.data.lock().unwrap();
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(&auth.base)
        || !valid(&auth, &data, &q)
    {
        return Err(invalid("invalid_request"));
    }
    if auth.mode == Mode::HostControl {
        let Some(pending) = data.reauthorization.as_ref().filter(|pending| {
            pending.current()
                && pending.request == q
                && Some(&pending.id) == form.reauthorization.as_ref()
        }) else {
            return Ok((
                StatusCode::FORBIDDEN,
                "重新授權請求已失效。請回 Gemini 重新發起連線。",
            )
                .into_response());
        };
        if !pending.approved {
            return Ok((
                StatusCode::FORBIDDEN,
                reauthorization_page(&pending.id, "<p>請先在 MCP-Local 核准這次重新授權。</p>"),
            )
                .into_response());
        }
        data.reauthorization = None;
    } else {
        if !data.pin.as_ref().is_some_and(|(pin, time)| {
            time.elapsed() < Duration::from_secs(300) && Some(pin) == form.pin.as_ref()
        }) {
            return Ok((
                StatusCode::FORBIDDEN,
                "配對碼不符或過期。請回上一頁，從 MCP-Local 重新複製配對碼。",
            )
                .into_response());
        }
        data.pin = None;
    }
    let code = random();
    let mut redirect = Url::parse(&q.redirect_uri).map_err(|_| invalid("invalid_redirect_uri"))?;
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state)
        .append_pair("iss", &auth.base);
    data.code = Some((code, q, Instant::now()));
    Ok(Redirect::to(redirect.as_str()).into_response())
}

#[derive(Deserialize)]
struct Token {
    grant_type: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

async fn token(State(auth): State<Shared>, headers: HeaderMap, Form(f): Form<Token>) -> Reply {
    let mut data = auth.data.lock().unwrap();
    let (id, secret, method) = if let Some(header) = headers.get(header::AUTHORIZATION) {
        let basic = header
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("Basic "))
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|v| String::from_utf8(v).ok())
            .ok_or_else(|| invalid("invalid_client"))?;
        let (id, key) = basic
            .split_once(':')
            .ok_or_else(|| invalid("invalid_client"))?;
        (id.to_owned(), Some(key.to_owned()), "client_secret_basic")
    } else {
        let method = if f.client_secret.is_some() {
            "client_secret_post"
        } else {
            "none"
        };
        (f.client_id.unwrap_or_default(), f.client_secret, method)
    };
    if !data
        .clients
        .get(&id)
        .is_some_and(|c| c.method == method && c.secret == secret)
    {
        return Err(invalid("invalid_client"));
    }
    if !auth.resource(f.resource.as_deref()) {
        return Err(invalid("invalid_target"));
    }
    match f.grant_type.as_str() {
        "authorization_code" => {
            let verifier = f.code_verifier.unwrap_or_default();
            if !data.code.as_ref().is_some_and(|(code, q, time)| {
                time.elapsed() < Duration::from_secs(90)
                    && Some(code) == f.code.as_ref()
                    && q.client_id == id
                    && Some(&q.redirect_uri) == f.redirect_uri.as_ref()
                    && (43..=128).contains(&verifier.len())
                    && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
                        == q.code_challenge
            }) {
                return Err(invalid("invalid_grant"));
            }
        }
        "refresh_token" => {
            if !data.session.as_ref().is_some_and(|s| {
                s.client == id && Some(s.refresh) == f.refresh_token.as_deref().map(digest)
            }) {
                return Err(invalid("invalid_grant"));
            }
        }
        _ => return Err(invalid("unsupported_grant_type")),
    }
    let access = random();
    let refresh = random();
    let session = Session {
        mode: auth.mode,
        client: id,
        access: digest(&access),
        refresh: digest(&refresh),
        issued: SystemTime::now(),
    };
    // Commit rotation before issuing credentials. A failed write leaves the previous grant usable.
    auth.persist(&data.clients[&session.client], &session)
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"temporarily_unavailable"})),
            )
        })?;
    if f.grant_type == "authorization_code" {
        data.code = None;
    }
    let response = json!({"access_token":access,"token_type":"Bearer","expires_in":3600,"refresh_token":refresh,"scope":"mcp"});
    data.session = Some(session);
    Ok(Json(response).into_response())
}

async fn require_token(State(auth): State<Shared>, mut request: Request, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|token| {
            auth.data.lock().unwrap().session.as_ref().is_some_and(|s| {
                s.access == digest(token)
                    && s.issued
                        .elapsed()
                        .is_ok_and(|age| age < Duration::from_secs(3600))
            })
        });
    if !authorized {
        return (StatusCode::UNAUTHORIZED,[(header::WWW_AUTHENTICATE,format!(r#"Bearer resource_metadata="{}/.well-known/oauth-protected-resource/mcp", scope="mcp""#,auth.base))]).into_response();
    }
    request.headers_mut().remove(header::AUTHORIZATION);
    next.run(request).await
}

async fn resource(State(auth): State<Shared>) -> Json<Value> {
    Json(
        json!({"resource":format!("{}/mcp",auth.base),"authorization_servers":[auth.base],"scopes_supported":["mcp"],"bearer_methods_supported":["header"]}),
    )
}

async fn metadata(State(auth): State<Shared>) -> Json<Value> {
    Json(
        json!({"issuer":auth.base,"authorization_endpoint":format!("{}/authorize",auth.base),"token_endpoint":format!("{}/token",auth.base),"registration_endpoint":format!("{}/register",auth.base),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"token_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post"],"scopes_supported":["mcp"],"code_challenge_methods_supported":["S256"]}),
    )
}

pub(super) fn routes(auth: Shared, mcp: Router) -> Router {
    let protected = mcp.route_layer(middleware::from_fn_with_state(auth.clone(), require_token));
    Router::new()
        .route("/.well-known/oauth-protected-resource",get(resource))
        .route("/.well-known/oauth-protected-resource/mcp",get(resource))
        .route("/.well-known/oauth-authorization-server",get(metadata))
        .route("/.well-known/oauth-authorization-server/mcp",get(metadata))
        .route("/register",post(register))
        .route("/authorize",get(authorize).post(consent))
        .route("/token",post(token))
        .layer(DefaultBodyLimit::max(16*1024))
        .with_state(auth)
        .merge(protected)
        .layer(middleware::from_fn(|req:Request,next:Next|async move{
            let mut response=next.run(req).await;
            let h=response.headers_mut();
            h.insert(header::CACHE_CONTROL,"no-store".parse().unwrap());
            h.insert(header::REFERRER_POLICY,"same-origin".parse().unwrap());
            h.insert(header::CONTENT_SECURITY_POLICY,"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
            response
        }))
}
