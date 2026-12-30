# HIVEConnect (MVP v0.1)

Open-Source Cross-Platform Remote Desktop & Remote Support (`Windows x86_64` & `macOS ARM64`) — Zero Subscription, Zero Paywall, Self-Hosted Ready.

## Architecture Overview

HIVEConnect separates signaling (`HIVE-Signal`) from encrypted media & input transport (`P2P UDP` with automatic fallback to `HIVE-Relay`).

```
HIVEConnect/
├── crates/
│   ├── hive-core/       # Binary protocol framing, Ed25519 identity, X25519 + ChaCha20-Poly1305 E2EE, P2P & Relay client
│   ├── hive-capture/    # OS screen capture abstraction (macOS ScreenCaptureKit/CoreGraphics, Windows DXGI/WGC)
│   ├── hive-input/      # OS input injection & Ctrl <-> Cmd cross-platform key mapping
│   ├── hive-codec/      # Adaptive quality video frame pipeline (Auto / High 60fps / Low Bandwidth)
│   └── hive-agent/      # Host & Client session runtime (stream loop, input loop, clipboard sync, host consent)
├── apps/
│   └── hive-desktop/    # Tauri v2 + React/TypeScript desktop app & live remote viewer
├── server/
│   ├── hive-signal/     # Lightweight Axum WebSocket signaling & rendezvous server (Ed25519 pinned)
│   └── hive-relay/      # Zero-knowledge E2EE packet relay fallback server
├── deploy/
│   └── docker-compose.yml
└── .github/workflows/
    └── build.yml
```

## Quick Start

### 1. Run Self-Hosted Signaling & Relay Nodes

Local Cargo:
```bash
cargo run -p hive-signal
cargo run -p hive-relay
```

Or via Docker Compose:
```bash
cd deploy && docker compose up -d --build
```

### 2. Run the Desktop App (Tauri v2)

```bash
cd apps/hive-desktop
npm install
npm run tauri dev
```

### 3. Run Workspace Tests

```bash
cargo test --workspace
```

## Licensing

- Core engine crates (`crates/*`): Dual-licensed under MIT OR Apache-2.0.
- Server & Desktop distribution (`server/*`, `apps/*`): AGPL-3.0-or-later.
