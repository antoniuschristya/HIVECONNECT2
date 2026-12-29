use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use hive_agent::{
    ClientCommand, ClientConnectConfig, ClientEvent, HostEvent, HostRuntimeConfig,
    connect_client_session, run_host_loop,
};
use hive_core::{
    AuthMethod, ConnectionMode, ConsentPolicy, InputEvent, KeyCode, ModifierMask, MouseButton,
    NodeIdentity, OsPlatform, QualityPreset, generate_otp, hash_password,
};
use serde::Serialize;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

#[derive(Clone, Serialize)]
pub struct NodeStatus {
    pub node_id: String,
    pub formatted_id: String,
    pub otp: String,
    pub signal_url: String,
    pub relay_url: String,
    pub pinned_server_pubkey: String,
    pub host_registered: bool,
    pub privacy_curtain: bool,
    pub allow_input_control: bool,
    pub platform_label: String,
}

#[derive(Clone, Serialize)]
struct FramePayload {
    frame_id: u64,
    width: u32,
    height: u32,
    rgba_base64: String,
}

#[derive(Clone, Serialize)]
struct SessionConnectedPayload {
    host_node_id: String,
    host_platform: String,
    transport: String,
    privacy_curtain: bool,
}

#[derive(Clone, Serialize)]
struct SessionDisconnectedPayload {
    reason: String,
}

struct SharedConfig {
    identity: NodeIdentity,
    signal_url: String,
    relay_url: String,
    pinned_server_pubkey: String,
    host_registered: bool,
}

pub struct AppState {
    config: Arc<Mutex<SharedConfig>>,
    otp_tx: watch::Sender<String>,
    consent_tx: watch::Sender<ConsentPolicy>,
    unattended_hash_tx: watch::Sender<Option<String>>,
    host_shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    client_cmd_tx: Mutex<Option<mpsc::UnboundedSender<ClientCommand>>>,
}

impl AppState {
    fn snapshot(&self) -> NodeStatus {
        let cfg = self.config.lock().unwrap();
        let consent = *self.consent_tx.borrow();
        NodeStatus {
            node_id: cfg.identity.node_id().as_str().to_string(),
            formatted_id: cfg.identity.node_id().formatted(),
            otp: self.otp_tx.borrow().clone(),
            signal_url: cfg.signal_url.clone(),
            relay_url: cfg.relay_url.clone(),
            pinned_server_pubkey: cfg.pinned_server_pubkey.clone(),
            host_registered: cfg.host_registered,
            privacy_curtain: consent.privacy_curtain,
            allow_input_control: consent.allow_input_control,
            platform_label: match OsPlatform::current() {
                OsPlatform::MacOsArm64 => "macOS ARM64".to_string(),
                OsPlatform::WindowsX64 => "Windows x86_64".to_string(),
                OsPlatform::Linux => "Linux".to_string(),
            },
        }
    }
}

fn spawn_host_background(app: AppHandle, state: &AppState) {
    if let Some(old_tx) = state.host_shutdown_tx.lock().unwrap().take() {
        let _ = old_tx.send(true);
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    *state.host_shutdown_tx.lock().unwrap() = Some(shutdown_tx);

    let (identity, signal_url, pinned) = {
        let mut cfg = state.config.lock().unwrap();
        cfg.host_registered = false;
        (
            cfg.identity.clone(),
            cfg.signal_url.clone(),
            if cfg.pinned_server_pubkey.trim().is_empty() {
                None
            } else {
                Some(cfg.pinned_server_pubkey.clone())
            },
        )
    };

    let otp_rx = state.otp_tx.subscribe();
    let consent_rx = state.consent_tx.subscribe();
    let unattended_rx = state.unattended_hash_tx.subscribe();
    let consent = *consent_rx.borrow();
    let config_arc = state.config.clone();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<HostEvent>();

    let app_ev = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                HostEvent::Registered { .. } => {
                    config_arc.lock().unwrap().host_registered = true;
                    if let Some(st) = app_ev.try_state::<AppState>() {
                        let _ = app_ev.emit("hive://host-status", st.snapshot());
                    }
                }
                HostEvent::SessionStarted {
                    peer_node_id,
                    transport,
                } => {
                    info!("Incoming session started from {peer_node_id} via {transport:?}");
                }
                HostEvent::Error { message } => {
                    warn!("Host runtime error: {message}");
                }
                _ => {}
            }
        }
    });

    tauri::async_runtime::spawn(async move {
        let cfg = HostRuntimeConfig {
            signal_ws_url: signal_url,
            pinned_server_pubkey: pinned,
            unattended_password_hash: None,
            consent,
            use_synthetic_capture: false,
        };
        if let Err(e) = run_host_loop(
            identity,
            otp_rx,
            consent_rx,
            unattended_rx,
            cfg,
            ev_tx,
            shutdown_rx,
        )
        .await
        {
            warn!("Host loop exited (will stay in local standby): {e}");
        }
    });
}

#[tauri::command]
fn get_node_status(state: State<'_, AppState>) -> NodeStatus {
    state.snapshot()
}

#[tauri::command]
fn regenerate_otp(state: State<'_, AppState>) -> String {
    let next = generate_otp();
    let _ = state.otp_tx.send(next.clone());
    next
}

#[tauri::command]
fn update_node_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    signal_url: String,
    relay_url: String,
    pinned_server_pubkey: String,
    unattended_password: Option<String>,
    privacy_curtain: bool,
    allow_input_control: bool,
) -> NodeStatus {
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.signal_url = signal_url;
        cfg.relay_url = relay_url;
        cfg.pinned_server_pubkey = pinned_server_pubkey;
    }

    if let Some(pw) = unattended_password {
        if !pw.is_empty() {
            let _ = state.unattended_hash_tx.send(Some(hash_password(&pw)));
        }
    }

    let mut consent = *state.consent_tx.borrow();
    consent.privacy_curtain = privacy_curtain;
    consent.allow_input_control = allow_input_control;
    let _ = state.consent_tx.send(consent);

    spawn_host_background(app, &state);
    state.snapshot()
}

#[tauri::command]
fn connect_remote(
    app: AppHandle,
    state: State<'_, AppState>,
    target_node_id: String,
    credential: String,
    quality: String,
) -> Result<(), String> {
    let (identity, signal_url, pinned) = {
        let cfg = state.config.lock().unwrap();
        (
            cfg.identity.clone(),
            cfg.signal_url.clone(),
            if cfg.pinned_server_pubkey.trim().is_empty() {
                None
            } else {
                Some(cfg.pinned_server_pubkey.clone())
            },
        )
    };

    let q_preset = match quality.as_str() {
        "High60Fps" => QualityPreset::High60Fps,
        "LowBandwidth" => QualityPreset::LowBandwidth,
        _ => QualityPreset::Auto,
    };

    let auth = if credential.len() == 6 && credential.chars().all(|c| c.is_ascii_alphanumeric()) {
        AuthMethod::OneTimePin(credential)
    } else {
        AuthMethod::UnattendedPassword(credential)
    };

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    *state.client_cmd_tx.lock().unwrap() = Some(cmd_tx);

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<ClientEvent>();
    let app_ev = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                ClientEvent::Connected {
                    host_node_id,
                    host_platform,
                    transport,
                    consent,
                } => {
                    let _ = app_ev.emit(
                        "hive://client-connected",
                        SessionConnectedPayload {
                            host_node_id,
                            host_platform: format!("{host_platform:?}"),
                            transport: format!("{transport:?}"),
                            privacy_curtain: consent.privacy_curtain,
                        },
                    );
                }
                ClientEvent::Frame(frame) => {
                    let _ = app_ev.emit(
                        "hive://frame",
                        FramePayload {
                            frame_id: frame.frame_id,
                            width: frame.width,
                            height: frame.height,
                            rgba_base64: B64.encode(&frame.rgba),
                        },
                    );
                }
                ClientEvent::Disconnected { reason } => {
                    let _ = app_ev.emit(
                        "hive://client-disconnected",
                        SessionDisconnectedPayload { reason },
                    );
                }
                _ => {}
            }
        }
    });

    let app_err = app.clone();
    tauri::async_runtime::spawn(async move {
        let cfg = ClientConnectConfig {
            signal_ws_url: signal_url,
            pinned_server_pubkey: pinned,
            target_node_id,
            auth,
            mode: ConnectionMode::ScreenControl,
            quality: q_preset,
        };
        if let Err(e) = connect_client_session(identity, cfg, ev_tx, cmd_rx).await {
            let _ = app_err.emit(
                "hive://client-disconnected",
                SessionDisconnectedPayload {
                    reason: e.to_string(),
                },
            );
        }
    });

    Ok(())
}

#[tauri::command]
fn disconnect_remote(state: State<'_, AppState>) {
    if let Some(tx) = state.client_cmd_tx.lock().unwrap().take() {
        let _ = tx.send(ClientCommand::Disconnect);
    }
}

#[tauri::command]
fn send_remote_mouse(
    state: State<'_, AppState>,
    kind: String,
    button: String,
    x_norm: f32,
    y_norm: f32,
) {
    let Some(tx) = state.client_cmd_tx.lock().unwrap().clone() else {
        return;
    };
    let btn = match button.as_str() {
        "Right" => MouseButton::Right,
        "Middle" => MouseButton::Middle,
        _ => MouseButton::Left,
    };
    let ev = match kind.as_str() {
        "down" => InputEvent::MouseButton {
            button: btn,
            pressed: true,
            x_norm,
            y_norm,
        },
        "up" => InputEvent::MouseButton {
            button: btn,
            pressed: false,
            x_norm,
            y_norm,
        },
        _ => InputEvent::MouseMove { x_norm, y_norm },
    };
    let _ = tx.send(ClientCommand::SendInput(ev));
}

#[tauri::command]
fn send_remote_key(
    state: State<'_, AppState>,
    key: String,
    pressed: bool,
    shift: bool,
    ctrl: bool,
    alt: bool,
    meta: bool,
) {
    let Some(tx) = state.client_cmd_tx.lock().unwrap().clone() else {
        return;
    };
    let parsed_key = match key.as_str() {
        "Enter" => KeyCode::Enter,
        "Escape" => KeyCode::Escape,
        "Backspace" => KeyCode::Backspace,
        "Tab" => KeyCode::Tab,
        " " => KeyCode::Space,
        "ArrowUp" => KeyCode::ArrowUp,
        "ArrowDown" => KeyCode::ArrowDown,
        "ArrowLeft" => KeyCode::ArrowLeft,
        "ArrowRight" => KeyCode::ArrowRight,
        "Delete" => KeyCode::Delete,
        "Home" => KeyCode::Home,
        "End" => KeyCode::End,
        "PageUp" => KeyCode::PageUp,
        "PageDown" => KeyCode::PageDown,
        other => {
            let mut chars = other.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => KeyCode::Char(c),
                _ => KeyCode::Named(other.to_string()),
            }
        }
    };

    let _ = tx.send(ClientCommand::SendInput(InputEvent::Key {
        key: parsed_key,
        pressed,
        modifiers: ModifierMask {
            shift,
            ctrl,
            alt,
            meta,
        },
        source_platform: OsPlatform::current(),
    }));
}

#[tauri::command]
fn send_remote_clipboard(state: State<'_, AppState>, text: String) {
    if let Some(tx) = state.client_cmd_tx.lock().unwrap().clone() {
        let _ = tx.send(ClientCommand::SendClipboard(text));
    }
}

#[tauri::command]
fn set_remote_quality(state: State<'_, AppState>, quality: String) {
    if let Some(tx) = state.client_cmd_tx.lock().unwrap().clone() {
        let q = match quality.as_str() {
            "High60Fps" => QualityPreset::High60Fps,
            "LowBandwidth" => QualityPreset::LowBandwidth,
            _ => QualityPreset::Auto,
        };
        let _ = tx.send(ClientCommand::SetQuality(q));
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();

    let identity = NodeIdentity::generate();
    let (otp_tx, _) = watch::channel(generate_otp());
    let (consent_tx, _) = watch::channel(ConsentPolicy::default());
    let (unattended_hash_tx, _) = watch::channel(None);

    let app_state = AppState {
        config: Arc::new(Mutex::new(SharedConfig {
            identity,
            signal_url: std::env::var("HIVE_SIGNAL_URL")
                .unwrap_or_else(|_| "ws://127.0.0.1:21116/ws".to_string()),
            relay_url: std::env::var("HIVE_RELAY_URL")
                .unwrap_or_else(|_| "ws://127.0.0.1:21117/relay".to_string()),
            pinned_server_pubkey: std::env::var("HIVE_SIGNAL_PUBKEY").unwrap_or_default(),
            host_registered: false,
        })),
        otp_tx,
        consent_tx,
        unattended_hash_tx,
        host_shutdown_tx: Mutex::new(None),
        client_cmd_tx: Mutex::new(None),
    };

    tauri::Builder::default()
        .manage(app_state)
        .setup(|app| {
            let state = app.state::<AppState>();
            spawn_host_background(app.handle().clone(), &state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_node_status,
            regenerate_otp,
            update_node_settings,
            connect_remote,
            disconnect_remote,
            send_remote_mouse,
            send_remote_key,
            send_remote_clipboard,
            set_remote_quality
        ])
        .run(tauri::generate_context!())
        .expect("error while running HIVEConnect desktop app");
}
