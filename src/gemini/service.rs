use crate::{
    monitor::{Bus, Record, Status},
    security::{self, SharedRuntime, channel::Mode},
    server::Server,
};
use axum::Router;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, JsonRpcMessage, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, ServerConfig, ServerResult,
    },
    service::{RequestContext, TxJsonRpcMessage},
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use std::{borrow::Cow, sync::Arc, time::Instant};

#[derive(Clone)]
struct GeminiHandler {
    server: Server,
    runtime: SharedRuntime,
    bus: Arc<Bus>,
    mode: Mode,
}

impl ServerHandler for GeminiHandler {
    fn get_info(&self) -> ServerConfig {
        self.server.get_info()
    }
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        self.server.supported_protocol_versions()
    }

    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.server.list_tools(params, context).await
    }
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if self.mode != Mode::ReadOnly {
            self.runtime
                .lock()
                .map_err(|_| ErrorData::internal_error("SECURITY_UNAVAILABLE", None))?
                .require_mode(self.mode)
                .map_err(|_| ErrorData::internal_error("SECURITY_UNCONFIRMED", None))?;
        }
        let id = context.id.clone();
        let started = Instant::now();
        let capture = self.bus.count_request().and_then(|epoch| {
            let message =
                serde_json::json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":request});
            let mut record = Record::begin(message, &request.name, self.mode)?;
            record.gemini = true;
            self.bus.publish(epoch, &record);
            Some((epoch, record))
        });
        let mut message: TxJsonRpcMessage<RoleServer> =
            match self.server.call_tool(request, context).await {
                Ok(result) => JsonRpcMessage::response(result.into(), id),
                Err(error) => JsonRpcMessage::error(error, Some(id)),
            };
        // Apply the same response filtering as STDIO before either observer sees it.
        {
            let mut runtime = self
                .runtime
                .lock()
                .map_err(|_| ErrorData::internal_error("SECURITY_UNAVAILABLE", None))?;
            security::protect_message(&mut message, &mut runtime);
        }
        if let Some((epoch, mut record)) = capture {
            let value = serde_json::to_value(&message).ok();
            let status = if value
                .as_ref()
                .is_some_and(|v| v.get("error").is_some() || v["result"]["isError"] == true)
            {
                Status::Error
            } else {
                Status::Success
            };
            record.finish(status, started, value, None);
            self.bus.publish(epoch, &record);
        }
        match message {
            JsonRpcMessage::Response(r) => match r.result {
                ServerResult::CallToolResult(result) => Ok(result.into()),
                ServerResult::CustomResult(safe) => {
                    serde_json::from_value::<CallToolResult>(safe.0)
                        .map(Into::into)
                        .map_err(|_| ErrorData::internal_error("FILTERED_OUTPUT_INVALID", None))
                }
                _ => Err(ErrorData::internal_error("UNEXPECTED_TOOL_RESPONSE", None)),
            },
            JsonRpcMessage::Error(e) => Err(e.error),
            _ => unreachable!(),
        }
    }
}

pub(super) fn router(
    domain: &str,
    server: Server,
    runtime: SharedRuntime,
    mode: Mode,
    bus: Bus,
) -> Router {
    let service = GeminiHandler {
        server,
        mode,
        runtime,
        bus: Arc::new(bus),
    };
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([domain])
        .with_allowed_origins(["https://gemini.google.com:443"])
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(1024 * 1024);
    let mcp = StreamableHttpService::new(
        move || Ok(service.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    Router::new().route_service("/mcp", mcp)
}
