# encrypted-socket-chat

[![CI](https://github.com/Ruzen05/encrypted-socket-chat/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/encrypted-socket-chat/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

An end-to-end authenticated TCP socket chat client and multi-room server built on Python `asyncio`, featuring ephemeral **X25519 ECDH** key exchange, **Ed25519** server identity signature verification (anti-MITM pinning), **HKDF-SHA256** directional key derivation, and replay-protected **ChaCha20-Poly1305** wire framing.

## Protocol & Architecture

```mermaid
sequenceDiagram
    participant C as Client
    participant S as EncryptedChatServer
    C->>S: ESC1 + Client Ephemeral X25519 PubKey
    S->>C: ESC1 + Server Ephemeral X25519 PubKey + Server Ed25519 PubKey + Sig(Transcript)
    Note over C,S: Verify Ed25519 Fingerprint & Signature<br/>HKDF-SHA256 -> c2s_key, s2c_key
    C->>S: Seq 0 [ChaCha20-Poly1305] join #general
    S->>C: Seq 0 [ChaCha20-Poly1305] Welcome + Fingerprint
```

## Quickstart

```bash
uv sync --dev

# Run self-contained local X25519 + ChaCha20-Poly1305 chat demo
uv run enc-chat demo

# Start server in terminal 1
uv run enc-chat serve --port 9099

# Send an encrypted message from terminal 2 (pinning printed fingerprint)
uv run enc-chat connect -u alice --port 9099 --fingerprint <fp> -m "Hello!"
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```
