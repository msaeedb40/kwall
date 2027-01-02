//! WebSocket streaming endpoint definitions and bounded broadcast hub for `kwall-secobs`.

use crate::auth::check_permission;
use crate::dto::WsFrame;
use crate::handlers::{current_timestamp_ns, ApiState};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kwall_common::Permission;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

pub const WS_ENDPOINTS: &[&str] = &[
    "/ws/v1/security",
    "/ws/v1/network",
    "/ws/v1/flows",
    "/ws/v1/metrics",
    "/ws/v1/logs",
    "/ws/v1/events",
    "/ws/v1/threats",
    "/ws/v1/xdr",
    "/ws/v1/agents",
];

const BROADCAST_CAPACITY: usize = 256;

/// Bounded per-stream broadcast hub for real-time WebSocket fan-out.
/// Slow subscribers lag and drop old frames rather than causing unbounded memory growth.
#[derive(Debug, Clone)]
pub struct EventBroadcaster {
    channels: Arc<Mutex<BTreeMap<String, broadcast::Sender<String>>>>,
    active_connections: Arc<AtomicU64>,
    event_seq: Arc<AtomicU64>,
}

impl Default for EventBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBroadcaster {
    pub fn new() -> Self {
        let mut map = BTreeMap::new();
        for &endpoint in WS_ENDPOINTS {
            if let Some(stream) = endpoint.strip_prefix("/ws/v1/") {
                let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
                map.insert(stream.to_owned(), tx);
            }
        }
        Self {
            channels: Arc::new(Mutex::new(map)),
            active_connections: Arc::new(AtomicU64::new(0)),
            event_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub fn is_valid_stream(stream: &str) -> bool {
        WS_ENDPOINTS
            .iter()
            .any(|endpoint| endpoint.strip_prefix("/ws/v1/") == Some(stream))
    }

    pub fn subscribe(&self, stream: &str) -> Option<broadcast::Receiver<String>> {
        let guard = self.channels.lock().ok()?;
        guard.get(stream).map(broadcast::Sender::subscribe)
    }

    /// Publish a JSON payload frame to all subscribers of `stream`.
    /// Returns the number of active receivers that received the message.
    pub fn publish(&self, stream: &str, payload: serde_json::Value) -> u64 {
        let seq = self
            .event_seq
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let frame = WsFrame {
            stream: stream.to_owned(),
            event_id: format!("ws-{stream}-{seq}"),
            timestamp_ns: current_timestamp_ns(),
            payload,
        };
        let Ok(encoded) = serde_json::to_string(&frame) else {
            return 0;
        };
        let Ok(guard) = self.channels.lock() else {
            return 0;
        };
        let Some(tx) = guard.get(stream) else {
            return 0;
        };
        u64::try_from(tx.send(encoded).unwrap_or(0)).unwrap_or(u64::MAX)
    }

    fn connection_opened(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    fn connection_closed(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Upgrade handler for `/ws/v1/{stream}` guarded by `Permission::ReadTelemetry`.
pub async fn ws_upgrade_handler(
    State(state): State<ApiState>,
    Path(stream): Path<String>,
    ws: WebSocketUpgrade,
    req: Request,
) -> Response {
    if !EventBroadcaster::is_valid_stream(&stream) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let role = state.authenticate_headers(req.headers());
    if !check_permission(role, Permission::ReadTelemetry) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(rx) = state.broadcaster().subscribe(&stream) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let broadcaster = state.broadcaster().clone();
    ws.on_upgrade(move |socket| handle_socket(socket, stream, rx, broadcaster))
}

async fn handle_socket(
    mut socket: WebSocket,
    stream: String,
    mut rx: broadcast::Receiver<String>,
    broadcaster: EventBroadcaster,
) {
    broadcaster.connection_opened();

    let ack = WsFrame {
        stream: stream.clone(),
        event_id: format!("ws-{stream}-ack"),
        timestamp_ns: current_timestamp_ns(),
        payload: json!({ "status": "connected", "stream": stream }),
    };
    if let Ok(encoded) = serde_json::to_string(&ack) {
        if socket.send(Message::Text(encoded.into())).await.is_err() {
            broadcaster.connection_closed();
            return;
        }
    }

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
            outbound = rx.recv() => {
                match outbound {
                    Ok(text) => {
                        if socket.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    broadcaster.connection_closed();
}
