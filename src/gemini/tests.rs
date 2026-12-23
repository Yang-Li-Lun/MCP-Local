use super::*;
use crate::{
    desktop_store::Config,
    settings::{ReaderSettings, WorkspaceSettings},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const HOST: &str = "fixture.ngrok-free.dev";
const REDIRECT: &str = "https://oauth-redirect.googleusercontent.com/r/gemini-fixture";

async fn send(app: &Router, path: &str, content: &str, body: String, bearer: &str) -> Response {
    let mut request = Request::builder()
        .uri(path)
        .header("host", HOST)
        .header("accept", "application/json, text/event-stream");
    if !content.is_empty() {
        request = request.method("POST").header("content-type", content);
    }
    if path.starts_with("/authorize") {
        request = request.header("origin", format!("https://{HOST}"))
    }
    if !bearer.is_empty() {
        request = request.header("authorization", format!("Bearer {bearer}"))
    }
    app.clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn read(response: Response) -> Value {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    assert!(
        status.is_success(),
        "{status} {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn gemini_auto_is_independent_of_credentials_and_general_settings() {
    let temp = tempfile::Builder::new()
        .prefix("gemini-auto-")
        .tempdir()
        .unwrap();
    let path = temp.path().join("state");
    assert!(!auto_connect(&path).unwrap());
    save(&path, HOST, "synthetic_ngrok").unwrap();
    let credential = std::fs::read(path.join(FILE)).unwrap();
    for enabled in [true, false] {
        set_auto_connect(&path, enabled).unwrap();
        assert_eq!(auto_connect(&path).unwrap(), enabled);
        assert_eq!(std::fs::read(path.join(FILE)).unwrap(), credential);
        assert!(!path.join("settings.json").exists());
    }
    std::fs::write(path.join(AUTO), b"invalid").unwrap();
    assert!(auto_connect(&path).is_err());
}

#[test]
fn domain_and_separate_dpapi_storage() {
    assert_eq!(domain(&format!("https://{HOST}/mcp")).unwrap(), HOST);
    for s in [
        "fake.example.org",
        "a.ngrok-free.dev@evil.test",
        "evil.ngrok-free.dev:123",
        "bad/x.ngrok-free.dev",
        "https://a.ngrok-free.dev/foo",
    ] {
        assert!(domain(s).is_err());
    }
    let temp = tempfile::Builder::new()
        .prefix("gemini-store-")
        .tempdir()
        .unwrap();
    let path = temp.path().join("state");
    let store = Store { path: path.clone() };
    let mut config = Config::default();
    config.workspace = WorkspaceSettings::single(temp.path().to_owned());
    config.tunnel = "tunnel_synthetic".into();
    config.update_key("synthetic_openai").unwrap();
    let saved = store.commit(config, None, false).unwrap();
    save(&path, HOST, "synthetic_ngrok").unwrap();
    let (host, key) = load(&path).unwrap().unwrap();
    assert_eq!(host, HOST);
    assert_eq!(key.as_str(), "synthetic_ngrok");
    assert!(
        !String::from_utf8_lossy(&std::fs::read(path.join(FILE)).unwrap())
            .contains("synthetic_ngrok")
    );
    let after = store.load().unwrap().unwrap();
    assert_eq!(after.revision, saved.revision);
    assert_eq!(after.config.key().unwrap().as_str(), "synthetic_openai");
}

#[tokio::test]
async fn pairing_pkce_read_only_mcp_and_refresh() {
    let temp = tempfile::Builder::new()
        .prefix("gemini-test-")
        .tempdir()
        .unwrap();
    let path = temp.path().join("state");
    let shared = temp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::write(shared.join("demo.txt"), "hello gemini").unwrap();
    let workspace = Workspace::new(
        ReaderSettings::default().normalize().unwrap(),
        WorkspaceSettings::single(shared.clone()),
    )
    .unwrap();
    let bus = Bus::create().unwrap();
    let auth = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    let runtime = Arc::new(std::sync::Mutex::new(
        security::Runtime::open(path.clone()).unwrap(),
    ));
    let mcp = service::router(
        HOST,
        Server::new(workspace, runtime.clone()),
        runtime,
        Mode::ReadOnly,
        Bus::connect(bus.name().into(), false).unwrap(),
    );
    let app = oauth::routes(auth.clone(), mcp.clone());
    let json = "application/json";
    let form = "application/x-www-form-urlencoded";
    let no_auth = send(&app, "/mcp", json, "{}".into(), "").await;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert!(
        no_auth.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("oauth-protected-resource/mcp")
    );
    let metadata = read(
        send(
            &app,
            "/.well-known/oauth-authorization-server",
            "",
            "".into(),
            "",
        )
        .await,
    )
    .await;
    assert_eq!(
        metadata["registration_endpoint"],
        format!("https://{HOST}/register")
    );
    let bad =
        json!({"redirect_uris":["https://oauth-redirect.googleusercontent.com.evil.test/r/fake"]});
    assert_eq!(
        send(&app, "/register", json, bad.to_string(), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let reg = json!({"redirect_uris":[REDIRECT],"token_endpoint_auth_method":"none"});
    let registered = read(send(&app, "/register", json, reg.to_string(), "").await).await;
    let client = registered["client_id"].as_str().unwrap();
    let verifier = "t".repeat(49);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let query = format!(
        "/authorize?client_id={client}&redirect_uri={REDIRECT}&response_type=code&state=123&code_challenge={challenge}&code_challenge_method=S256&resource=https://{HOST}/mcp"
    );
    assert_eq!(
        send(&app, &query, "", String::new(), "").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&app, &query, form, "pin=wrong".into(), "")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let pin = format!("pin={}", auth.pair().as_str());
    let response = send(&app, &query, form, pin.clone(), "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        send(&app, &query, form, pin, "").await.status(),
        StatusCode::FORBIDDEN
    );
    let uri = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = uri.query_pairs().find(|(k, _)| k == "code").unwrap().1;
    let data = format!(
        "grant_type=authorization_code&client_id={client}&code={code}&redirect_uri={REDIRECT}&code_verifier={verifier}"
    );
    assert_eq!(
        send(&app, "/token", form, format!("{data}x"), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let tokens = read(send(&app, "/token", form, data.clone(), "").await).await;
    assert_eq!(
        send(&app, "/token", form, data, "").await.status(),
        StatusCode::BAD_REQUEST
    );
    let bearer = tokens["access_token"].as_str().unwrap();
    drop(app);
    drop(auth);
    assert!(
        !oauth::Auth::open("other.ngrok-free.dev", &path, [1; 32])
            .unwrap()
            .paired()
    );
    assert!(!oauth::Auth::open(HOST, &path, [2; 32]).unwrap().paired());
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    assert!(restored.paired());
    let app = oauth::routes(restored.clone(), mcp.clone());
    let rpc = |method: &str, params: Value| {
        json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string()
    };
    let init = rpc(
        "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gemini-test","version":"1"}}),
    );
    let info = read(send(&app, "/mcp", json, init, bearer).await).await;
    assert_eq!(
        info["result"]["serverInfo"]["name"], "local-files-readonly",
        "{info}"
    );
    let list = rpc("tools/list", json!({}));
    let tools = read(send(&app, "/mcp", json, list.clone(), bearer).await).await;
    let items = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(items.len(), 22);
    assert!(!items.iter().any(|x| x["name"] == "start_process"));
    let request = rpc(
        "tools/call",
        json!({"name":"read_file","arguments":{"path":"demo.txt"}}),
    );
    let result = read(send(&app, "/mcp", json, request.clone(), bearer).await).await;
    assert!(result.to_string().contains("hello gemini"), "{result}");
    assert!(!result.to_string().contains("mcp-local/source-review"));
    let forbidden = rpc(
        "tools/call",
        json!({"name":"write_file","arguments":{"path":"demo.txt","text":"changed"}}),
    );
    let result = read(send(&app, "/mcp", json, forbidden, bearer).await).await;
    assert_eq!(result["result"]["isError"], true);
    assert_eq!(
        std::fs::read_to_string(shared.join("demo.txt")).unwrap(),
        "hello gemini"
    );
    let mut policy = security::policy::Policy::default();
    policy.enabled = true;
    security::policy::Store(path.clone())
        .save(policy, "")
        .unwrap();
    std::fs::write(shared.join("demo.txt"), "Bearer synthetic_token_1234567890").unwrap();
    let result = read(send(&app, "/mcp", json, request, bearer).await).await;
    assert!(
        !result.to_string().contains("synthetic_token_1234567890"),
        "{result}"
    );
    let records = bus.poll(&mut 0).1;
    assert!(records.len() >= 6);
    for (_, _, record) in records {
        assert!(record.gemini);
        assert!(
            !serde_json::to_string(&record)
                .unwrap()
                .contains("synthetic_token_1234567890")
        );
    }
    let refresh = format!(
        "grant_type=refresh_token&client_id={client}&refresh_token={}",
        tokens["refresh_token"].as_str().unwrap()
    );
    restored.simulate_inactivity(90);
    drop(app);
    drop(restored);
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    let app = oauth::routes(restored, mcp.clone());
    assert_eq!(
        send(&app, "/mcp", json, list.clone(), bearer)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let next = read(send(&app, "/token", form, refresh.clone(), "").await).await;
    drop(app);
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    let app = oauth::routes(restored.clone(), mcp.clone());
    assert_eq!(
        send(&app, "/token", form, refresh, "").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, "/mcp", json, list.clone(), bearer)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &app,
            "/mcp",
            json,
            list.clone(),
            next["access_token"].as_str().unwrap()
        )
        .await
        .status(),
        StatusCode::OK
    );
    // Mode changes are bound to this client, with no new OAuth grant.
    assert!(restored.set_mode("different", Mode::HostControl).is_err());
    restored.set_mode(client, Mode::DeveloperControl).unwrap();
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    assert_eq!(restored.mode, Mode::DeveloperControl);
    restored.set_mode(client, Mode::HostControl).unwrap();
    let elevated = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    assert_eq!(elevated.mode, Mode::HostControl);
    assert_eq!(
        oauth::Auth::open(HOST, &path, [2; 32]).unwrap().mode,
        Mode::ReadOnly
    );

    let mut authority = security::authority::Authority::new(path.clone());
    let primary = authority.begin(Mode::ReadOnly).unwrap();
    let mut chat = security::Runtime::attach(path.clone(), &primary, Mode::ReadOnly).unwrap();
    let secondary = authority.begin_gemini(Mode::HostControl).unwrap();
    let runtime = Arc::new(std::sync::Mutex::new(
        security::Runtime::attach(path.clone(), &secondary, Mode::HostControl).unwrap(),
    ));
    let mut config = Config::default();
    config.workspace = WorkspaceSettings::single(shared.clone());
    assert!(
        build_server(
            config.clone(),
            Mode::DeveloperControl,
            runtime.clone(),
            None
        )
        .await
        .is_err()
    );
    let server = build_server(config, Mode::HostControl, runtime.clone(), None)
        .await
        .unwrap();
    let host_app = oauth::routes(
        elevated.clone(),
        service::router(
            HOST,
            server.clone(),
            runtime.clone(),
            Mode::HostControl,
            Bus::connect(bus.name().into(), false).unwrap(),
        ),
    );
    let bearer = next["access_token"].as_str().unwrap();
    let tools = read(send(&host_app, "/mcp", json, list.clone(), bearer).await).await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 36);
    assert_eq!(
        send(&host_app, "/register", json, reg.to_string(), "")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    authority.tick();
    authority.tick_gemini();
    assert_eq!(authority.view().reports.len(), 2);
    assert!(chat.require_mode(Mode::HostControl).is_err());
    let write = rpc(
        "tools/call",
        json!({"name":"write_file","arguments":{"path":"output.txt","content":"isolated"}}),
    );
    let response = read(send(&host_app, "/mcp", json, write, bearer).await).await;
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        std::fs::read_to_string(shared.join("output.txt")).unwrap(),
        "isolated"
    );
    let policy_store = security::policy::Store(path.clone());
    let prior = policy_store.load().unwrap();
    let mut updated = prior.policy;
    updated.enabled = false;
    authority.save(updated, &prior.revision).unwrap();
    chat.heartbeat();
    runtime.lock().unwrap().heartbeat();
    authority.tick();
    authority.tick_gemini();
    assert_eq!(
        authority.view().effective,
        security::authority::Effective::Confirmed
    );
    drop(chat);
    authority.close();
    assert!(
        runtime
            .lock()
            .unwrap()
            .require_mode(Mode::HostControl)
            .is_ok()
    );
    let renewed = read(
        send(
            &host_app,
            "/token",
            form,
            format!(
                "grant_type=refresh_token&client_id={client}&refresh_token={}",
                next["refresh_token"].as_str().unwrap()
            ),
            "",
        )
        .await,
    )
    .await;

    let page = send(&host_app, &query, "", String::new(), "").await;
    assert_eq!(page.status(), StatusCode::OK);
    let earlier = elevated.pending_reauthorization().unwrap();
    let page = send(&host_app, &query, "", String::new(), "").await;
    assert_eq!(page.status(), StatusCode::OK);
    let pending = elevated.pending_reauthorization().unwrap();
    assert!(!elevated.approve_reauthorization(&earlier));
    let html = to_bytes(page.into_body(), 8192).await.unwrap();
    let html = std::str::from_utf8(&html).unwrap();
    assert!(html.contains("重新授權 Gemini 主機控制"));
    assert!(html.contains(&format!(r#"name="reauthorization" value="{pending}""#)));
    assert!(html.contains(&format!("<strong>{}</strong>", &pending[..8])));
    assert!(!html.contains(r#"name="pin""#));
    let consent = format!("reauthorization={pending}");
    let other_client = query.replace(&format!("client_id={client}&"), "client_id=other&");
    let bad_redirect = query.replace(REDIRECT, &format!("{REDIRECT}-different"));
    for invalid in [&other_client, &bad_redirect] {
        assert_eq!(
            send(&host_app, invalid, "", String::new(), "")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&host_app, invalid, form, consent.clone(), "")
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        send(&host_app, &query, form, consent.clone(), "")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(elevated.approve_reauthorization(&pending));
    assert!(elevated.pending_reauthorization().is_none());
    assert_eq!(
        send(
            &host_app,
            &query.replace("state=123&", "state=changed&"),
            form,
            consent.clone(),
            ""
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    let response = send(&host_app, &query, form, consent.clone(), "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        send(&host_app, &query, form, consent, "").await.status(),
        StatusCode::FORBIDDEN
    );
    let uri = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let code = uri.query_pairs().find(|(k, _)| k == "code").unwrap().1;
    let exchange = format!(
        "grant_type=authorization_code&client_id={client}&code={code}&redirect_uri={REDIRECT}&code_verifier={verifier}"
    );
    let reauthorized = read(send(&host_app, "/token", form, exchange, "").await).await;
    assert_eq!(
        send(
            &host_app,
            "/mcp",
            json,
            list.clone(),
            renewed["access_token"].as_str().unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let tools = read(
        send(
            &host_app,
            "/mcp",
            json,
            list.clone(),
            reauthorized["access_token"].as_str().unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 36);
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    assert_eq!(restored.mode, Mode::HostControl);
    restored.set_mode(client, Mode::ReadOnly).unwrap();
    server.shutdown().await.unwrap();
    drop(host_app);
    drop(server);
    drop(runtime);
    authority.close_gemini();
    let restored = oauth::Auth::open(HOST, &path, [1; 32]).unwrap();
    assert_eq!(restored.mode, Mode::ReadOnly);
    let app = oauth::routes(restored.clone(), mcp);
    let next = reauthorized;
    assert_eq!(
        send(
            &app,
            "/mcp",
            json,
            list.clone(),
            next["access_token"].as_str().unwrap()
        )
        .await
        .status(),
        StatusCode::OK
    );
    restored.revoke().unwrap();
    let last = format!(
        "grant_type=refresh_token&client_id={client}&refresh_token={}",
        next["refresh_token"].as_str().unwrap()
    );
    assert_eq!(
        send(&app, "/token", form, last, "").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &app,
            "/mcp",
            json,
            list,
            next["access_token"].as_str().unwrap()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(!oauth::Auth::open(HOST, &path, [1; 32]).unwrap().paired());
}

#[test]
fn network_loss_retries_but_tls_failure_and_cancellation_stop() {
    use ngrok::session::ConnectError;
    assert!(transient(&ConnectError::Tcp(
        std::io::ErrorKind::TimedOut.into()
    )));
    assert!(!transient(&ConnectError::Tls(
        std::io::ErrorKind::InvalidData.into()
    )));
    assert!(!transient(&ConnectError::Canceled));
}

#[tokio::test]
async fn stalled_session_without_heartbeats_reports_network_failure() {
    let (sender, receiver) = tokio::sync::watch::channel(());
    sender.send_replace(());
    let error = watch_heartbeat(receiver, Duration::from_millis(10))
        .await
        .unwrap_err();
    assert!(!error.downcast_ref::<NetworkFailure>().unwrap().0.stable_run);
}
