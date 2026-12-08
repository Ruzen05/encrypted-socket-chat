# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `encrypted-socket-chat`.
- Implemented ephemeral X25519 ECDH key exchange + HKDF-SHA256 directional key schedule.
- Implemented Ed25519 identity signature verification for server handshake authentication.
- Implemented replay-protected ChaCha20-Poly1305 AEAD wire framing, multi-room asyncio server, client, and Rich CLI.
