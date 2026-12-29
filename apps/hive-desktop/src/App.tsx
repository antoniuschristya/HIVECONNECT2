import React, { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Lang, translations } from "./i18n";

interface NodeStatus {
  node_id: string;
  formatted_id: string;
  otp: string;
  signal_url: string;
  relay_url: string;
  pinned_server_pubkey: string;
  host_registered: boolean;
  privacy_curtain: boolean;
  allow_input_control: boolean;
  platform_label: string;
}

interface DeviceRecord {
  name: string;
  id: string;
  os: string;
  favorite?: boolean;
}

interface FramePayload {
  frame_id: number;
  width: number;
  height: number;
  rgba_base64: string;
}

interface SessionConnectedPayload {
  host_node_id: string;
  host_platform: string;
  transport: string;
  privacy_curtain: boolean;
}

type TabKey = "recent" | "favorites" | "lan" | "addressbook";

const isTauriEnv = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export default function App() {
  const [lang, setLang] = useState<Lang>("en");
  const t = translations[lang];

  const [status, setStatus] = useState<NodeStatus>({
    node_id: "849204715",
    formatted_id: "849 204 715",
    otp: "k9m4x2",
    signal_url: "ws://127.0.0.1:21116/ws",
    relay_url: "ws://127.0.0.1:21117/relay",
    pinned_server_pubkey: "",
    host_registered: false,
    privacy_curtain: false,
    allow_input_control: true,
    platform_label: "macOS ARM64 / Win x64",
  });

  const [remoteId, setRemoteId] = useState("");
  const [remotePin, setRemotePin] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<TabKey>("recent");
  const [modalOpen, setModalOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const [signalDraft, setSignalDraft] = useState(status.signal_url);
  const [relayDraft, setRelayDraft] = useState(status.relay_url);
  const [pubkeyDraft, setPubkeyDraft] = useState(status.pinned_server_pubkey);
  const [unattendedDraft, setUnattendedDraft] = useState("");
  const [privacyDraft, setPrivacyDraft] = useState(false);
  const [allowInputDraft, setAllowInputDraft] = useState(true);

  const [recentDevices, setRecentDevices] = useState<DeviceRecord[]>([]);
  const [savedDevices] = useState<DeviceRecord[]>([
    { name: "MacBook Pro M3 Max", id: "512 908 331", os: "macOS ARM64", favorite: true },
    { name: "Workstation-Win11", id: "774 120 894", os: "Windows x86_64", favorite: true },
  ]);

  // Active Remote Viewer state
  const [activeSession, setActiveSession] = useState<SessionConnectedPayload | null>(null);
  const [quality, setQuality] = useState<"Auto" | "High60Fps" | "LowBandwidth">("Auto");
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const toastTimer = useRef<number | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 2600);
  };

  useEffect(() => {
    if (!isTauriEnv()) return;

    invoke<NodeStatus>("get_node_status")
      .then((res) => {
        setStatus(res);
        setSignalDraft(res.signal_url);
        setRelayDraft(res.relay_url);
        setPubkeyDraft(res.pinned_server_pubkey);
        setPrivacyDraft(res.privacy_curtain);
        setAllowInputDraft(res.allow_input_control);
      })
      .catch((err) => console.warn("get_node_status:", err));

    const unlistenHost = listen<NodeStatus>("hive://host-status", (ev) => {
      setStatus(ev.payload);
    });
    const unlistenConn = listen<SessionConnectedPayload>("hive://client-connected", (ev) => {
      setConnecting(false);
      setActiveSession(ev.payload);
    });
    const unlistenDisc = listen<{ reason: string }>("hive://client-disconnected", (ev) => {
      setConnecting(false);
      setActiveSession(null);
      showToast(ev.payload.reason);
    });
    const unlistenFrame = listen<FramePayload>("hive://frame", (ev) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const { width, height, rgba_base64 } = ev.payload;
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      const bin = atob(rgba_base64);
      const bytes = new Uint8ClampedArray(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      const imgData = new ImageData(bytes, width, height);
      ctx.putImageData(imgData, 0, 0);
    });

    return () => {
      unlistenHost.then((f) => f());
      unlistenConn.then((f) => f());
      unlistenDisc.then((f) => f());
      unlistenFrame.then((f) => f());
    };
  }, []);

  const copyText = (text: string, msg: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    showToast(msg);
  };

  const handleRegenerateOtp = async () => {
    if (isTauriEnv()) {
      const nextOtp = await invoke<string>("regenerate_otp");
      setStatus((prev) => ({ ...prev, otp: nextOtp }));
    } else {
      const chars = "abcdefghjkmnpqrstuvwxyz23456789";
      const next = Array.from({ length: 6 }, () => chars[Math.floor(Math.random() * chars.length)]).join("");
      setStatus((prev) => ({ ...prev, otp: next }));
    }
    showToast(t.toastOtpRefreshed);
  };

  const handleConnect = async (mode: "ScreenControl" | "FileTransfer" | "RemoteShell") => {
    setDropdownOpen(false);
    if (!remoteId.trim()) {
      showToast(t.toastEnterId);
      return;
    }
    if (!remotePin.trim()) {
      showToast(t.toastEnterPin);
      return;
    }
    if (mode !== "ScreenControl") {
      showToast(`${mode} will ship in Milestone v0.5 (Blueprint Section 5.2)`);
      return;
    }

    setRecentDevices((prev) => {
      const filtered = prev.filter((d) => d.id !== remoteId.trim());
      return [{ name: `Node ${remoteId.trim()}`, id: remoteId.trim(), os: "P2P E2EE" }, ...filtered];
    });

    showToast(`${t.toastConnecting} ${remoteId}...`);
    if (isTauriEnv()) {
      setConnecting(true);
      try {
        await invoke("connect_remote", {
          targetNodeId: remoteId.trim(),
          credential: remotePin.trim(),
          quality,
        });
      } catch (e) {
        setConnecting(false);
        showToast(String(e));
      }
    }
  };

  const handleSaveSettings = async () => {
    if (isTauriEnv()) {
      const updated = await invoke<NodeStatus>("update_node_settings", {
        signalUrl: signalDraft.trim(),
        relayUrl: relayDraft.trim(),
        pinnedServerPubkey: pubkeyDraft.trim(),
        unattendedPassword: unattendedDraft.trim() || null,
        privacyCurtain: privacyDraft,
        allowInputControl: allowInputDraft,
      });
      setStatus(updated);
    } else {
      setStatus((prev) => ({
        ...prev,
        signal_url: signalDraft.trim(),
        relay_url: relayDraft.trim(),
        pinned_server_pubkey: pubkeyDraft.trim(),
        privacy_curtain: privacyDraft,
        allow_input_control: allowInputDraft,
      }));
    }
    setModalOpen(false);
    showToast(t.toastServerSaved);
  };

  const sendCanvasMouse = (kind: "move" | "down" | "up", e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!isTauriEnv() || !canvasRef.current) return;
    const rect = canvasRef.current.getBoundingClientRect();
    const xNorm = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const yNorm = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    const button = e.button === 2 ? "Right" : e.button === 1 ? "Middle" : "Left";
    invoke("send_remote_mouse", { kind, button, xNorm, yNorm }).catch(() => {});
  };

  const sendCanvasKey = (pressed: boolean, e: React.KeyboardEvent<HTMLCanvasElement>) => {
    if (!isTauriEnv()) return;
    e.preventDefault();
    invoke("send_remote_key", {
      key: e.key,
      pressed,
      shift: e.shiftKey,
      ctrl: e.ctrlKey,
      alt: e.altKey,
      meta: e.metaKey,
    }).catch(() => {});
  };

  if (activeSession) {
    return (
      <div className="viewer-shell">
        <div className="viewer-toolbar">
          <div className="viewer-toolbar-group">
            <strong>HIVEConnect Viewer</strong>
            <span className="viewer-pill">Host: {activeSession.host_node_id}</span>
            <span className="viewer-pill">{activeSession.transport} • E2EE ChaCha20</span>
            {activeSession.privacy_curtain && (
              <span className="viewer-pill" style={{ background: "#b45309" }}>
                {t.privacyActiveBanner}
              </span>
            )}
          </div>
          <div className="viewer-toolbar-group">
            <select
              className="viewer-select"
              value={quality}
              onChange={(e) => {
                const next = e.target.value as typeof quality;
                setQuality(next);
                if (isTauriEnv()) invoke("set_remote_quality", { quality: next }).catch(() => {});
              }}
            >
              <option value="Auto">{t.qualityAuto}</option>
              <option value="High60Fps">{t.qualityHigh}</option>
              <option value="LowBandwidth">{t.qualityLow}</option>
            </select>
            <button
              className="btn-secondary"
              onClick={async () => {
                const clip = await navigator.clipboard.readText().catch(() => "");
                if (clip && isTauriEnv()) {
                  await invoke("send_remote_clipboard", { text: clip });
                  showToast("Clipboard synced to host");
                }
              }}
            >
              {t.sendClipboard}
            </button>
            <button
              className="btn-danger"
              onClick={() => {
                if (isTauriEnv()) invoke("disconnect_remote").catch(() => {});
                setActiveSession(null);
              }}
            >
              {t.disconnect}
            </button>
          </div>
        </div>
        <div className="viewer-stage">
          <canvas
            ref={canvasRef}
            className="viewer-canvas"
            tabIndex={0}
            onMouseMove={(e) => sendCanvasMouse("move", e)}
            onMouseDown={(e) => sendCanvasMouse("down", e)}
            onMouseUp={(e) => sendCanvasMouse("up", e)}
            onKeyDown={(e) => sendCanvasKey(true, e)}
            onKeyUp={(e) => sendCanvasKey(false, e)}
            onContextMenu={(e) => e.preventDefault()}
          />
        </div>
        {toast && <div className="toast">{toast}</div>}
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="titlebar">
        <div className="titlebar-left">
          <span>HIVEConnect v0.1</span>
          <span className="badge-oss">{t.ossBadge}</span>
        </div>

        <div className="titlebar-actions">
          <div className="lang-toggle" role="group" aria-label="Language Switcher">
            <button
              className={`lang-btn ${lang === "en" ? "active" : ""}`}
              onClick={() => setLang("en")}
            >
              EN
            </button>
            <button
              className={`lang-btn ${lang === "id" ? "active" : ""}`}
              onClick={() => setLang("id")}
            >
              ID
            </button>
          </div>

          <button className="menu-btn" onClick={() => setModalOpen(true)} title="Settings">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <line x1="4" y1="6" x2="20" y2="6" />
              <line x1="4" y1="12" x2="20" y2="12" />
              <line x1="4" y1="18" x2="20" y2="18" />
            </svg>
          </button>
        </div>
      </header>

      <div className="workspace">
        <aside className="sidebar">
          <div>
            <div className="brand">
              <div className="brand-logo">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round">
                  <polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2" />
                  <circle cx="12" cy="12" r="2.5" fill="currentColor" />
                </svg>
              </div>
              <span className="brand-name">HIVEConnect</span>
            </div>

            <h1 className="section-title">{t.yourDesktop}</h1>
            <p className="section-desc">{t.desktopDesc}</p>

            <div className="credential-block">
              <div className="cred-header">
                <span>{t.deviceIdLabel}</span>
                <button
                  className="icon-btn"
                  onClick={() => copyText(status.formatted_id, t.toastIdCopied)}
                  title="Copy ID"
                >
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                  </svg>
                </button>
              </div>
              <div className="cred-value-row">
                <span className="device-id">{status.formatted_id}</span>
              </div>
            </div>

            <div className="credential-block">
              <div className="cred-header">
                <span>{t.otpLabel}</span>
              </div>
              <div className="cred-value-row">
                <span className="otp-value">{status.otp}</span>
                <div className="icon-actions">
                  <button className="icon-btn" onClick={handleRegenerateOtp} title={t.refreshOtpTitle}>
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                      <polyline points="21 3 21 9 15 9" />
                    </svg>
                  </button>
                  <button
                    className="icon-btn"
                    onClick={() => copyText(status.otp, t.toastOtpCopied)}
                    title={t.copyOtpTitle}
                  >
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                    </svg>
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div className="sidebar-footer">
            <div className="mode-pill">
              <span>{t.platformLabel}</span>
              <strong>{status.platform_label}</strong>
            </div>
            <div className="mode-pill">
              <span>{t.encryptionLabel}</span>
              <strong>E2EE • ChaCha20</strong>
            </div>
          </div>
        </aside>

        <main className="main-panel">
          <div className="main-top">
            <div className="connect-card">
              <div className="card-header">
                <h2>{t.controlTitle}</h2>
                <span className="help-icon" title={t.helpTooltip}>
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <circle cx="12" cy="12" r="10" />
                    <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
                    <line x1="12" y1="17" x2="12.01" y2="17" />
                  </svg>
                </span>
              </div>

              <div className="input-row">
                <input
                  type="text"
                  className="remote-input"
                  placeholder={t.inputPlaceholder}
                  value={remoteId}
                  onChange={(e) => setRemoteId(e.target.value)}
                  maxLength={14}
                />
                <input
                  type="password"
                  className="remote-input"
                  placeholder={t.pinPlaceholder}
                  value={remotePin}
                  onChange={(e) => setRemotePin(e.target.value)}
                />
              </div>

              <div className="connect-actions">
                <button
                  className="btn-connect"
                  disabled={connecting}
                  onClick={() => handleConnect("ScreenControl")}
                >
                  {connecting ? t.connectingBtn : t.connectBtn}
                </button>
                <button
                  className="btn-dropdown"
                  onClick={() => setDropdownOpen((v) => !v)}
                  aria-label="More connection modes"
                >
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                    <polyline points="6 9 12 15 18 9" />
                  </svg>
                </button>

                {dropdownOpen && (
                  <div className="dropdown-menu">
                    <button className="dropdown-item" onClick={() => handleConnect("ScreenControl")}>
                      <span>🖥️</span> <span>{t.modeScreen}</span>
                    </button>
                    <button className="dropdown-item" onClick={() => handleConnect("FileTransfer")}>
                      <span>📁</span> <span>{t.modeFile}</span>
                    </button>
                    <button className="dropdown-item" onClick={() => handleConnect("RemoteShell")}>
                      <span>⌨️</span> <span>{t.modeShell}</span>
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="tabs-bar">
            <div className="tab-list">
              {(
                [
                  ["recent", t.tabRecent],
                  ["favorites", t.tabFavorites],
                  ["lan", t.tabDiscovery],
                  ["addressbook", t.tabAddressBook],
                ] as [TabKey, string][]
              ).map(([key, label]) => (
                <button
                  key={key}
                  className={`tab-btn ${activeTab === key ? "active" : ""}`}
                  onClick={() => setActiveTab(key)}
                >
                  <span>{label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="tab-content">
            {activeTab === "recent" && recentDevices.length === 0 ? (
              <>
                <div className="empty-illustration">
                  <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                    <rect x="2" y="3" width="20" height="14" rx="2" />
                    <line x1="8" y1="21" x2="16" y2="21" />
                    <line x1="12" y1="17" x2="12" y2="21" />
                  </svg>
                </div>
                <div className="empty-title">{t.emptyRecentTitle}</div>
                <div className="empty-sub">{t.emptyRecentSub}</div>
              </>
            ) : (
              <div className="device-grid">
                {(activeTab === "recent"
                  ? recentDevices
                  : activeTab === "lan"
                  ? [{ name: "This Host (Loopback)", id: status.formatted_id, os: status.platform_label }]
                  : savedDevices
                ).map((d) => (
                  <div
                    key={d.id}
                    className="device-card"
                    onClick={() => {
                      setRemoteId(d.id);
                      showToast(`Selected ${d.id}`);
                    }}
                  >
                    <div className="dev-meta">
                      <h4>{d.name}</h4>
                      <span>
                        {d.id} • {d.os}
                      </span>
                    </div>
                    <span className="dev-badge">Ready</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <footer className="statusbar">
            <div className="status-left">
              <span className={`status-dot ${status.host_registered ? "" : "offline"}`} />
              <span>{status.host_registered ? t.statusReady : t.statusOffline}</span>
              <span className="status-link" onClick={() => setModalOpen(true)}>
                {t.statusSelfHost}
              </span>
            </div>
            <div>
              <span>NAT: Cone (Direct UDP / Relay &lt; 1.5s)</span>
            </div>
          </footer>
        </main>
      </div>

      {modalOpen && (
        <div
          className="modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setModalOpen(false);
          }}
        >
          <div className="modal-box">
            <h3>{t.modalTitle}</h3>
            <p>{t.modalDesc}</p>

            <label className="field-label">{t.signalLabel}</label>
            <input
              type="text"
              className="field-input"
              value={signalDraft}
              onChange={(e) => setSignalDraft(e.target.value)}
            />

            <label className="field-label">{t.relayLabel}</label>
            <input
              type="text"
              className="field-input"
              value={relayDraft}
              onChange={(e) => setRelayDraft(e.target.value)}
            />

            <label className="field-label">{t.pubKeyLabel}</label>
            <input
              type="text"
              className="field-input"
              placeholder="ed25519:..."
              value={pubkeyDraft}
              onChange={(e) => setPubkeyDraft(e.target.value)}
            />

            <label className="field-label">{t.unattendedLabel}</label>
            <input
              type="password"
              className="field-input"
              placeholder="Leave empty to keep current"
              value={unattendedDraft}
              onChange={(e) => setUnattendedDraft(e.target.value)}
            />

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={privacyDraft}
                onChange={(e) => setPrivacyDraft(e.target.checked)}
              />
              <span>{t.privacyCurtainLabel}</span>
            </label>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={allowInputDraft}
                onChange={(e) => setAllowInputDraft(e.target.checked)}
              />
              <span>{t.allowInputLabel}</span>
            </label>

            <div className="modal-footer">
              <button className="btn-secondary" onClick={() => setModalOpen(false)}>
                {t.cancelBtn}
              </button>
              <button className="btn-connect" onClick={handleSaveSettings}>
                {t.saveBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
