"""Tests for X25519 key exchange, Ed25519 verification, ChaCha20 chat, rooms, DMs, and CLI."""

from __future__ import annotations

import asyncio

import pytest
from typer.testing import CliRunner

from encrypted_socket_chat.cli import app as cli_app
from encrypted_socket_chat.services.client import EncryptedChatClient
from encrypted_socket_chat.services.crypto import (
    CryptoHandshakeError,
    derive_directional_keys,
)
from encrypted_socket_chat.services.server import EncryptedChatServer


def test_directional_key_separation() -> None:
    c2s, s2c = derive_directional_keys(b"secret" * 5, b"transcript-bytes")
    assert len(c2s) == 32
    assert len(s2c) == 32
    assert c2s != s2c


@pytest.mark.asyncio
async def test_encrypted_socket_chat_rooms_dm_and_mitm_fingerprint_rejection() -> None:
    server = EncryptedChatServer(host="127.0.0.1", port=0)
    port = await server.start()

    try:
        # Wrong pinned fingerprint must abort handshake
        bad_cli = EncryptedChatClient(
            "mallory",
            "127.0.0.1",
            port,
            expected_fingerprint="000000000000000000000000",
        )
        with pytest.raises(CryptoHandshakeError):
            await bad_cli.connect()

        alice = EncryptedChatClient(
            "alice", "127.0.0.1", port, expected_fingerprint=server.fingerprint
        )
        bob = EncryptedChatClient("bob", "127.0.0.1", port, expected_fingerprint=server.fingerprint)

        w_alice = await alice.connect()
        assert "#general" in w_alice.body
        w_bob = await bob.connect()
        assert server.fingerprint in w_bob.body

        join_notice = await alice.receive_one()
        assert "bob joined" in join_notice.body

        # Broadcast encrypted room chat
        await alice.send_chat("Encrypted hello from Alice!")
        b_msg = await bob.receive_one()
        assert b_msg.sender == "alice"
        assert b_msg.body == "Encrypted hello from Alice!"

        # Direct encrypted message + /who
        await bob.send_chat("/dm alice Private reply")
        dm = await alice.receive_one()
        assert dm.kind == "dm"
        assert dm.body == "Private reply"

        await alice.send_chat("/who")
        who = await alice.receive_one()
        assert "alice" in who.body and "bob" in who.body

        await alice.close()
        await bob.close()
        await asyncio.sleep(0.05)
    finally:
        await server.stop()


def test_cli_demo_runs_end_to_end() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["demo"])
    assert res.exit_code == 0
    assert "Top secret direct reply!" in res.output
