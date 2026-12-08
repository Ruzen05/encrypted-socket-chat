"""X25519 key exchange, Ed25519 identity authentication, HKDF, and ChaCha20-Poly1305."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_MAGIC = b"ESC1"


class CryptoHandshakeError(ValueError):
    """Raised when ECDH handshake, signature verification, or AEAD decryption fails."""


def generate_identity_keypair() -> ed25519.Ed25519PrivateKey:
    """Create a fresh Ed25519 signing identity for server verification."""
    return ed25519.Ed25519PrivateKey.generate()


def public_key_fingerprint(pub: ed25519.Ed25519PublicKey) -> str:
    """Return short SHA-256 hex fingerprint of an Ed25519 public key."""
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:24]


def derive_directional_keys(
    shared_secret: bytes,
    transcript: bytes,
) -> tuple[bytes, bytes]:
    """Derive separate 32-byte keys for client->server and server->client directions."""
    salt = hashlib.sha256(transcript).digest()
    c2s = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"esc-client-to-server-v1",
    ).derive(shared_secret)
    s2c = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"esc-server-to-client-v1",
    ).derive(shared_secret)
    return c2s, s2c


class EncryptedChannel:
    """Authenticated, replay-protected ChaCha20-Poly1305 encrypted TCP frame channel."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        send_key: bytes,
        recv_key: bytes,
        max_frame_bytes: int = 65536,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self._send_aead = ChaCha20Poly1305(send_key)
        self._recv_aead = ChaCha20Poly1305(recv_key)
        self._send_seq = 0
        self._recv_seq = 0
        self.max_frame_bytes = max_frame_bytes

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + struct.pack("!Q", seq)

    async def send_bytes(self, plaintext: bytes) -> None:
        """Encrypt and transmit one length-prefixed AEAD frame."""
        seq = self._send_seq
        self._send_seq += 1
        aad = struct.pack("!Q", seq)
        ct = self._send_aead.encrypt(self._nonce(seq), plaintext, aad)
        frame = aad + ct
        self.writer.write(struct.pack("!I", len(frame)) + frame)
        await self.writer.drain()

    async def recv_bytes(self) -> bytes:
        """Read, sequence-verify, and decrypt one AEAD frame."""
        hdr = await self.reader.readexactly(4)
        (frame_len,) = struct.unpack("!I", hdr)
        if frame_len < 8 or frame_len > self.max_frame_bytes:
            raise CryptoHandshakeError(f"Invalid encrypted frame length: {frame_len}")

        frame = await self.reader.readexactly(frame_len)
        (seq,) = struct.unpack("!Q", frame[:8])
        if seq != self._recv_seq:
            raise CryptoHandshakeError("Frame sequence mismatch (replay/reorder detected)")
        self._recv_seq += 1

        try:
            return self._recv_aead.decrypt(self._nonce(seq), frame[8:], frame[:8])
        except InvalidTag as exc:
            raise CryptoHandshakeError("AEAD authentication tag verification failed") from exc

    async def send_text(self, text: str) -> None:
        """Encrypt and send UTF-8 string payload."""
        await self.send_bytes(text.encode())

    async def recv_text(self) -> str:
        """Receive and decode UTF-8 payload."""
        return (await self.recv_bytes()).decode("utf-8")

    async def close(self) -> None:
        """Close the underlying stream writer gracefully."""
        self.writer.close()
        with contextlib.suppress(Exception):
            await self.writer.wait_closed()


async def perform_server_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity_key: ed25519.Ed25519PrivateKey,
    max_frame_bytes: int = 65536,
) -> EncryptedChannel:
    """Execute ephemeral X25519 ECDH + Ed25519 signature handshake (server side)."""
    client_hello = await reader.readexactly(4 + 32)
    if client_hello[:4] != PROTOCOL_MAGIC:
        raise CryptoHandshakeError("Invalid protocol magic header")
    client_pub_bytes = client_hello[4:]
    client_pub = x25519.X25519PublicKey.from_public_bytes(client_pub_bytes)

    srv_eph = x25519.X25519PrivateKey.generate()
    srv_eph_bytes = srv_eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    id_pub_bytes = identity_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    transcript = PROTOCOL_MAGIC + client_pub_bytes + srv_eph_bytes
    signature = identity_key.sign(transcript)

    writer.write(PROTOCOL_MAGIC + srv_eph_bytes + id_pub_bytes + signature)
    await writer.drain()

    shared = srv_eph.exchange(client_pub)
    c2s, s2c = derive_directional_keys(shared, transcript)
    return EncryptedChannel(
        reader=reader,
        writer=writer,
        send_key=s2c,
        recv_key=c2s,
        max_frame_bytes=max_frame_bytes,
    )


async def perform_client_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    expected_fingerprint: str | None = None,
    max_frame_bytes: int = 65536,
) -> tuple[EncryptedChannel, str]:
    """Execute ephemeral X25519 ECDH + verify server Ed25519 signature (client side)."""
    cli_eph = x25519.X25519PrivateKey.generate()
    cli_pub_bytes = cli_eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    writer.write(PROTOCOL_MAGIC + cli_pub_bytes)
    await writer.drain()

    server_hello = await reader.readexactly(4 + 32 + 32 + 64)
    if server_hello[:4] != PROTOCOL_MAGIC:
        raise CryptoHandshakeError("Invalid server handshake magic")

    srv_eph_bytes = server_hello[4:36]
    srv_id_bytes = server_hello[36:68]
    signature = server_hello[68:132]

    srv_id_pub = ed25519.Ed25519PublicKey.from_public_bytes(srv_id_bytes)
    fingerprint = public_key_fingerprint(srv_id_pub)
    if expected_fingerprint is not None and fingerprint != expected_fingerprint:
        raise CryptoHandshakeError(
            f"Server fingerprint mismatch: expected {expected_fingerprint}, got {fingerprint}"
        )

    transcript = PROTOCOL_MAGIC + cli_pub_bytes + srv_eph_bytes
    try:
        srv_id_pub.verify(signature, transcript)
    except InvalidSignature as exc:
        raise CryptoHandshakeError("Server handshake signature invalid!") from exc

    srv_pub = x25519.X25519PublicKey.from_public_bytes(srv_eph_bytes)
    shared = cli_eph.exchange(srv_pub)
    c2s, s2c = derive_directional_keys(shared, transcript)
    channel = EncryptedChannel(
        reader=reader,
        writer=writer,
        send_key=c2s,
        recv_key=s2c,
        max_frame_bytes=max_frame_bytes,
    )
    return channel, fingerprint
