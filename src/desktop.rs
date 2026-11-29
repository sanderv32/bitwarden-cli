//! Touch ID unlock through the Bitwarden desktop app.
//!
//! The desktop app (>= 2026.9.0) answers SDK IPC requests from the official CLI:
//! a Noise-encrypted RPC channel carried over the desktop's native-messaging
//! proxy (`desktop_proxy --client=cli`). We speak the same protocol, using
//! `bitwarden-ipc` for the Noise session and RPC layer, and supply only the
//! transport: native-messaging frames (4-byte native-endian length + JSON) on
//! the proxy's stdio.
//!
//! The Noise handshake is unauthenticated (`Noise_NN`), so callers must
//! validate the returned key against one they already trust.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine;
use bitwarden_crypto::{BitwardenLegacyKeyBytes, SymmetricCryptoKey};
use bitwarden_ipc::{
    CommunicationBackend, CommunicationBackendReceiver, Endpoint, ErrorKind, IncomingMessage,
    IpcClient, IpcClientExt, IpcClientImpl, IpcErrorKind, NoiseCryptoProvider, OutgoingMessage,
    RpcRequest, Source, discover::DiscoverRequest,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, broadcast, oneshot};
use tokio::time::timeout;
use tracing::{debug, info};

/// Same limit the desktop proxy and official CLI enforce.
const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const NO_INTERACTION_TIMEOUT: Duration = Duration::from_secs(5);
/// Time the user gets to answer the Touch ID dialog.
const INTERACTION_TIMEOUT: Duration = Duration::from_secs(60);
const MINIMUM_DESKTOP_VERSION: [u32; 3] = [2026, 9, 0];
/// Overrides proxy discovery; same variable the official CLI honours.
const PROXY_PATH_ENV: &str = "BITWARDEN_DESKTOP_PROXY_PATH";

#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("desktop biometric unlock is not supported on this platform")]
    Unsupported,
    #[error("Bitwarden desktop app not found (set {PROXY_PATH_ENV} to its desktop_proxy)")]
    ProxyNotFound,
    #[error("failed to start desktop_proxy: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("could not connect to the Bitwarden desktop app (is it running?)")]
    NotConnected,
    #[error("Bitwarden desktop {0} is too old; biometric unlock needs 2026.9.0 or newer")]
    UnsupportedVersion(String),
    #[error(
        "desktop app can't unlock account {user_id} with Touch ID ({status:?}): Touch ID may be \
         unavailable (e.g. laptop lid closed), or the account isn't logged in to the desktop app \
         with \"Unlock with Touch ID\" enabled"
    )]
    NotEnabled {
        user_id: String,
        status: BiometricsStatus,
    },
    #[error("biometric unlock was cancelled or failed")]
    Cancelled,
    #[error("timed out waiting for the desktop app")]
    Timeout,
    #[error("desktop IPC request failed: {0}")]
    Request(String),
    #[error("desktop app returned an invalid key")]
    InvalidKey,
}

// --- RPC types, mirrored from sdk-internal `bitwarden-shared-unlock/src/wasm/biometrics.rs`
// (that module is wasm-only, so it can't be depended on from a native build).

/// Biometric capability state reported by the desktop app for a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BiometricsStatus {
    Available,
    UnlockNeeded,
    HardwareUnavailable,
    NotEnabled,
}

#[derive(Debug, Serialize, Deserialize)]
struct GetBiometricsStatusRequest {
    user_id: String,
}

impl RpcRequest for GetBiometricsStatusRequest {
    type Response = BiometricsStatus;
    const NAME: &str = "GetBiometricsStatus";
}

#[derive(Debug, Serialize, Deserialize)]
struct UnlockBiometricsRequest {
    user_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct UnlockBiometricsResponse {
    /// Base64 of the encoded user key; `None` if the prompt was cancelled.
    user_key: Option<String>,
}

impl RpcRequest for UnlockBiometricsRequest {
    type Response = UnlockBiometricsResponse;
    const NAME: &str = "UnlockBiometrics";
}

// --- Native-messaging wire format (see clients `libs/common/src/platform/ipc/ipc-message.ts`).

#[derive(Debug, Serialize, Deserialize)]
struct WireMessage {
    destination: Endpoint,
    payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    topic: Option<String>,
}

#[derive(Serialize)]
struct WireOutgoing<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    message: &'a WireMessage,
}

#[derive(Deserialize)]
struct WireIncoming {
    #[serde(rename = "type")]
    kind: Option<String>,
    command: Option<String>,
    message: Option<WireMessage>,
    #[serde(rename = "originalSource")]
    original_source: Option<Source>,
}

/// What a frame from the proxy means to us.
#[derive(Debug)]
enum Frame {
    Connected,
    Disconnected,
    Ipc(IncomingMessage),
    Ignored,
}

fn parse_frame(bytes: &[u8]) -> Frame {
    let Ok(wire) = serde_json::from_slice::<WireIncoming>(bytes) else {
        return Frame::Ignored;
    };
    match (wire.command.as_deref(), wire.kind.as_deref(), wire.message) {
        (Some("connected"), _, _) => Frame::Connected,
        (Some("disconnected"), _, _) => Frame::Disconnected,
        (
            _,
            Some(kind @ ("bitwarden-ipc-message" | "forwarded-bitwarden-ipc-message")),
            Some(m),
        ) => {
            let source = if kind == "forwarded-bitwarden-ipc-message" {
                match wire.original_source {
                    Some(s) => s,
                    None => return Frame::Ignored,
                }
            } else {
                Source::DesktopMain
            };
            Frame::Ipc(IncomingMessage {
                payload: m.payload,
                destination: m.destination,
                source,
                topic: m.topic,
            })
        }
        _ => Frame::Ignored,
    }
}

fn encode_frame(message: &OutgoingMessage) -> Result<Vec<u8>, ProxySendError> {
    let wire = WireMessage {
        destination: message.destination.clone(),
        payload: message.payload.clone(),
        topic: message.topic.clone(),
    };
    let json = serde_json::to_vec(&WireOutgoing {
        kind: "bitwarden-ipc-message",
        message: &wire,
    })
    .map_err(|e| ProxySendError(e.to_string()))?;
    if json.len() > MAX_MESSAGE_SIZE {
        return Err(ProxySendError("message too large".into()));
    }
    let len = u32::try_from(json.len()).map_err(|_| ProxySendError("message too large".into()))?;
    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&len.to_ne_bytes());
    frame.extend_from_slice(&json);
    Ok(frame)
}

/// Reads one native-messaging frame. `Ok(None)` on clean EOF.
async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "desktop message exceeds 1 MiB",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

// --- CommunicationBackend over the proxy's stdio.

#[derive(Debug)]
struct ProxySendError(#[allow(dead_code)] String);

impl IpcErrorKind for ProxySendError {
    fn kind(&self) -> ErrorKind {
        ErrorKind::Unreachable
    }
}

#[derive(Debug)]
struct ProxyClosed;

impl IpcErrorKind for ProxyClosed {
    fn kind(&self) -> ErrorKind {
        ErrorKind::Fatal
    }
}

struct ProxyBackend<W> {
    writer: Mutex<W>,
    incoming: broadcast::Sender<IncomingMessage>,
}

struct ProxyReceiver(Mutex<broadcast::Receiver<IncomingMessage>>);

impl<W: AsyncWrite + Unpin + Send + Sync + 'static> CommunicationBackend for ProxyBackend<W> {
    type SendError = ProxySendError;
    type Receiver = ProxyReceiver;

    async fn send(&self, message: OutgoingMessage) -> Result<(), Self::SendError> {
        let frame = encode_frame(&message)?;
        let mut writer = self.writer.lock().await;
        writer
            .write_all(&frame)
            .await
            .map_err(|e| ProxySendError(e.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|e| ProxySendError(e.to_string()))
    }

    fn subscribe(&self) -> impl std::future::Future<Output = Self::Receiver> + Send + Sync {
        std::future::ready(ProxyReceiver(Mutex::new(self.incoming.subscribe())))
    }
}

impl CommunicationBackendReceiver for ProxyReceiver {
    type ReceiveError = ProxyClosed;

    async fn receive(&self) -> Result<IncomingMessage, Self::ReceiveError> {
        let mut rx = self.0.lock().await;
        loop {
            match rx.recv().await {
                Ok(m) => return Ok(m),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    debug!("desktop IPC receiver lagged by {n} messages");
                }
                Err(broadcast::error::RecvError::Closed) => return Err(ProxyClosed),
            }
        }
    }
}

/// Pumps frames from the proxy into the broadcast channel; signals `connected`
/// once. Dropping the sender on exit closes the receivers, which stops the
/// IPC client loop.
async fn pump(
    mut reader: impl AsyncRead + Unpin,
    tx: broadcast::Sender<IncomingMessage>,
    connected: oneshot::Sender<()>,
) {
    let mut connected = Some(connected);
    loop {
        match read_frame(&mut reader).await {
            Ok(Some(bytes)) => match parse_frame(&bytes) {
                Frame::Connected => {
                    if let Some(c) = connected.take() {
                        let _ = c.send(());
                    }
                }
                Frame::Disconnected => break,
                Frame::Ipc(m) => {
                    let _ = tx.send(m);
                }
                Frame::Ignored => debug!("ignoring desktop frame"),
            },
            Ok(None) => break,
            Err(e) => {
                debug!("desktop proxy read failed: {e}");
                break;
            }
        }
    }
}

fn proxy_path() -> Result<PathBuf, DesktopError> {
    if let Some(p) = std::env::var_os(PROXY_PATH_ENV).filter(|p| !p.is_empty()) {
        let p = PathBuf::from(p);
        return if p.exists() {
            Ok(p)
        } else {
            Err(DesktopError::ProxyNotFound)
        };
    }
    if !cfg!(target_os = "macos") {
        return Err(DesktopError::Unsupported);
    }
    let mut candidates = vec![PathBuf::from(
        "/Applications/Bitwarden.app/Contents/MacOS/desktop_proxy",
    )];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(
            PathBuf::from(home).join("Applications/Bitwarden.app/Contents/MacOS/desktop_proxy"),
        );
    }
    candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or(DesktopError::ProxyNotFound)
}

fn parse_version(v: &str) -> Option<[u32; 3]> {
    // Strip pre-release/build suffixes like "2026.11.0-beta".
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u32>().ok());
    let major = parts.next()??;
    let minor = parts.next().flatten().unwrap_or(0);
    let patch = parts.next().flatten().unwrap_or(0);
    Some([major, minor, patch])
}

async fn with_timeout<T>(
    limit: Duration,
    fut: impl std::future::Future<Output = Result<T, bitwarden_ipc::RequestError>>,
) -> Result<T, DesktopError> {
    timeout(limit, fut)
        .await
        .map_err(|_| DesktopError::Timeout)?
        .map_err(|e| DesktopError::Request(e.to_string()))
}

/// Asks the desktop app to unlock `user_id` (account UUID) with Touch ID and
/// returns the user key it releases.
///
/// # Errors
/// Returns a [`DesktopError`] if the desktop app can't be reached, is too old,
/// doesn't have biometrics enabled for this account, or the user cancels.
pub async fn unlock_user_key(user_id: &str) -> Result<SymmetricCryptoKey, DesktopError> {
    let path = proxy_path()?;
    debug!("spawning {}", path.display());
    let mut child: Child = Command::new(&path)
        .arg("--client=cli")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(DesktopError::Spawn)?;
    let stdin = child.stdin.take().ok_or(DesktopError::NotConnected)?;
    let stdout = child.stdout.take().ok_or(DesktopError::NotConnected)?;

    let (tx, _) = broadcast::channel(64);
    let (connected_tx, connected_rx) = oneshot::channel();
    let pump_task = tokio::spawn(pump(stdout, tx.clone(), connected_tx));

    let result = async {
        timeout(CONNECT_TIMEOUT, connected_rx)
            .await
            .map_err(|_| DesktopError::NotConnected)?
            .map_err(|_| DesktopError::NotConnected)?;

        let backend = ProxyBackend {
            writer: Mutex::new(stdin),
            incoming: tx,
        };
        let client = IpcClientImpl::new(
            NoiseCryptoProvider::new(),
            backend,
            tokio::sync::RwLock::new(HashMap::new()),
        );
        client
            .start(None)
            .await
            .map_err(|e| DesktopError::Request(e.to_string()))?;

        let discovered = with_timeout(
            NO_INTERACTION_TIMEOUT,
            client.request(DiscoverRequest, Endpoint::DesktopRenderer, None),
        )
        .await?;
        info!("connected to Bitwarden desktop {}", discovered.version);
        match parse_version(&discovered.version) {
            Some(v) if v >= MINIMUM_DESKTOP_VERSION => {}
            _ => return Err(DesktopError::UnsupportedVersion(discovered.version)),
        }

        let status = with_timeout(
            NO_INTERACTION_TIMEOUT,
            client.request(
                GetBiometricsStatusRequest {
                    user_id: user_id.to_string(),
                },
                Endpoint::DesktopRenderer,
                None,
            ),
        )
        .await?;
        if !matches!(
            status,
            BiometricsStatus::Available | BiometricsStatus::UnlockNeeded
        ) {
            return Err(DesktopError::NotEnabled {
                user_id: user_id.to_string(),
                status,
            });
        }

        let response = with_timeout(
            INTERACTION_TIMEOUT,
            client.request(
                UnlockBiometricsRequest {
                    user_id: user_id.to_string(),
                },
                Endpoint::DesktopRenderer,
                None,
            ),
        )
        .await?;
        let b64 = response.user_key.ok_or(DesktopError::Cancelled)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| DesktopError::InvalidKey)?;
        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(bytes))
            .map_err(|_| DesktopError::InvalidKey)
    }
    .await;

    pump_task.abort();
    let _ = child.kill().await;
    result
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing_and_minimum() {
        assert_eq!(parse_version("2026.11.0"), Some([2026, 11, 0]));
        assert_eq!(parse_version("2026.9.1-beta"), Some([2026, 9, 1]));
        assert_eq!(parse_version("2026.9"), Some([2026, 9, 0]));
        assert_eq!(parse_version("garbage"), None);
        assert!(parse_version("2026.8.5").is_some_and(|v| v < MINIMUM_DESKTOP_VERSION));
        assert!(parse_version("2026.9.0").is_some_and(|v| v >= MINIMUM_DESKTOP_VERSION));
    }

    #[test]
    fn parses_proxy_frames() {
        assert!(matches!(
            parse_frame(br#"{"command":"connected"}"#),
            Frame::Connected
        ));
        assert!(matches!(
            parse_frame(br#"{"command":"disconnected"}"#),
            Frame::Disconnected
        ));
        assert!(matches!(parse_frame(b"not json"), Frame::Ignored));

        let Frame::Ipc(m) = parse_frame(
            br#"{"type":"bitwarden-ipc-message","message":{"destination":{"Cli":{"id":"Own"}},"payload":[1,2,3],"topic":"t"}}"#,
        ) else {
            panic!("expected ipc frame");
        };
        assert_eq!(m.payload, vec![1, 2, 3]);
        assert_eq!(m.source, Source::DesktopMain);
        assert_eq!(m.topic.as_deref(), Some("t"));

        let Frame::Ipc(m) = parse_frame(
            br#"{"type":"forwarded-bitwarden-ipc-message","message":{"destination":{"Cli":{"id":"Own"}},"payload":[]},"originalSource":"DesktopRenderer"}"#,
        ) else {
            panic!("expected forwarded ipc frame");
        };
        assert_eq!(m.source, Source::DesktopRenderer);
        assert_eq!(m.topic, None);

        // Forwarded without an originalSource is not trusted.
        assert!(matches!(
            parse_frame(
                br#"{"type":"forwarded-bitwarden-ipc-message","message":{"destination":"DesktopMain","payload":[]}}"#
            ),
            Frame::Ignored
        ));
    }

    #[tokio::test]
    async fn frame_round_trip() {
        let frame = encode_frame(&OutgoingMessage {
            payload: vec![9, 8],
            destination: Endpoint::DesktopRenderer,
            topic: Some("RpcRequestMessage".into()),
        })
        .unwrap_or_default();
        let mut reader = frame.as_slice();
        let body = read_frame(&mut reader)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        assert_eq!(json["type"], "bitwarden-ipc-message");
        assert_eq!(json["message"]["destination"], "DesktopRenderer");
        assert_eq!(json["message"]["payload"], serde_json::json!([9, 8]));
        assert_eq!(json["message"]["topic"], "RpcRequestMessage");
        assert!(read_frame(&mut reader).await.ok().flatten().is_none());
    }
}

/// Live check against a running desktop app: an unknown account must be
/// reported as not enabled (and must not trigger Touch ID).
/// Run with `cargo test -- --ignored live_desktop --nocapture`.
#[cfg(test)]
#[tokio::test]
#[ignore = "needs a running Bitwarden desktop app"]
async fn live_desktop_unknown_user() {
    let r = unlock_user_key("00000000-0000-4000-8000-000000000000").await;
    println!("live result: {:?}", r.as_ref().map(|_| "key"));
    assert!(matches!(r, Err(DesktopError::NotEnabled { .. })));
}
