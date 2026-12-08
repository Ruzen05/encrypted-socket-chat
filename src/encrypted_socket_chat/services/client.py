"""Asyncio client for connecting to EncryptedChatServer over X25519+ChaCha20-Poly1305."""

from __future__ import annotations

import asyncio

from encrypted_socket_chat.models import ChatFrame
from encrypted_socket_chat.services.crypto import (
    EncryptedChannel,
    perform_client_handshake,
)


class EncryptedChatClient:
    """Async client session managing handshake, encrypted send/receive, and room commands."""

    def __init__(
        self,
        username: str,
        host: str = "127.0.0.1",
        port: int = 9099,
        room: str = "general",
        expected_fingerprint: str | None = None,
    ) -> None:
        self.username = username
        self.host = host
        self.port = port
        self.room = room
        self.expected_fingerprint = expected_fingerprint
        self.channel: EncryptedChannel | None = None
        self.server_fingerprint: str | None = None

    async def connect(self) -> ChatFrame:
        """Open TCP socket, verify server Ed25519 signature, derive keys, and join room."""
        reader, writer = await asyncio.open_connection(self.host, self.port)
        self.channel, self.server_fingerprint = await perform_client_handshake(
            reader,
            writer,
            expected_fingerprint=self.expected_fingerprint,
        )
        await self.channel.send_text(
            ChatFrame(
                kind="join", sender=self.username, room=self.room, body="hello"
            ).model_dump_json()
        )
        welcome_raw = await self.channel.recv_text()
        return ChatFrame.model_validate_json(welcome_raw)

    async def send_chat(self, message: str) -> None:
        """Send an encrypted broadcast message or `/dm` / `/join` / `/who` slash command."""
        assert self.channel is not None
        stripped = message.strip()
        if stripped.startswith("/dm "):
            parts = stripped.split(" ", 2)
            if len(parts) == 3:
                frame = ChatFrame(
                    kind="dm",
                    sender=self.username,
                    room=self.room,
                    recipient=parts[1],
                    body=parts[2],
                )
            else:
                frame = ChatFrame(kind="chat", sender=self.username, room=self.room, body=stripped)
        elif stripped.startswith("/join "):
            new_room = stripped.split(" ", 1)[1].lstrip("#").strip() or "general"
            self.room = new_room
            frame = ChatFrame(kind="join", sender=self.username, room=new_room, body="switch")
        elif stripped == "/who":
            frame = ChatFrame(kind="who", sender=self.username, room=self.room, body="who")
        else:
            frame = ChatFrame(kind="chat", sender=self.username, room=self.room, body=message)

        await self.channel.send_text(frame.model_dump_json())

    async def receive_one(self, timeout: float = 5.0) -> ChatFrame:
        """Receive and decrypt the next ChatFrame from the server."""
        assert self.channel is not None
        raw = await asyncio.wait_for(self.channel.recv_text(), timeout=timeout)
        return ChatFrame.model_validate_json(raw)

    async def close(self) -> None:
        """Close the encrypted socket connection."""
        if self.channel is not None:
            await self.channel.close()
