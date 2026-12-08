"""Asyncio encrypted multi-room TCP chat server."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ed25519

from encrypted_socket_chat.models import ChatFrame
from encrypted_socket_chat.services.crypto import (
    CryptoHandshakeError,
    EncryptedChannel,
    generate_identity_keypair,
    perform_server_handshake,
    public_key_fingerprint,
)


@dataclass
class ConnectedClient:
    """Active authenticated chat participant."""

    username: str
    room: str
    channel: EncryptedChannel


class EncryptedChatServer:
    """Handles X25519+Ed25519 handshakes, room broadcasts, and encrypted DMs."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9099,
        identity_key: ed25519.Ed25519PrivateKey | None = None,
        max_frame_bytes: int = 65536,
    ) -> None:
        self.host = host
        self.port = port
        self.identity_key = identity_key or generate_identity_keypair()
        self.fingerprint = public_key_fingerprint(self.identity_key.public_key())
        self.max_frame_bytes = max_frame_bytes
        self.clients: dict[str, ConnectedClient] = {}
        self.wire_frames_observed = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        """Bind TCP server and return the listening port number."""
        self._server = await asyncio.start_server(self._handle_conn, self.host, self.port)
        sockets = self._server.sockets
        if sockets:
            self.port = int(sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        """Close all connected client streams and shut down the server."""
        for c in list(self.clients.values()):
            await c.channel.close()
        self.clients.clear()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _send_frame(self, channel: EncryptedChannel, frame: ChatFrame) -> None:
        self.wire_frames_observed += 1
        await channel.send_text(frame.model_dump_json())

    async def _broadcast_room(
        self,
        room: str,
        frame: ChatFrame,
        exclude: str | None = None,
    ) -> None:
        for name, client in list(self.clients.items()):
            if client.room == room and name != exclude:
                with contextlib.suppress(Exception):
                    await self._send_frame(client.channel, frame)

    async def _handle_conn(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        username: str | None = None
        channel: EncryptedChannel | None = None
        try:
            channel = await perform_server_handshake(
                reader,
                writer,
                self.identity_key,
                max_frame_bytes=self.max_frame_bytes,
            )
            join_raw = await channel.recv_text()
            self.wire_frames_observed += 1
            join_frame = ChatFrame.model_validate_json(join_raw)
            username = join_frame.sender.strip() or "guest"
            if username in self.clients:
                await self._send_frame(
                    channel,
                    ChatFrame(
                        kind="error",
                        sender="server",
                        body=f"Username '{username}' is already connected.",
                    ),
                )
                return

            room = join_frame.room or "general"
            self.clients[username] = ConnectedClient(username=username, room=room, channel=channel)
            await self._send_frame(
                channel,
                ChatFrame(
                    kind="system",
                    sender="server",
                    room=room,
                    body=f"Joined #{room} over ChaCha20-Poly1305 (fp={self.fingerprint})",
                ),
            )
            await self._broadcast_room(
                room,
                ChatFrame(
                    kind="system",
                    sender="server",
                    room=room,
                    body=f"{username} joined #{room}",
                ),
                exclude=username,
            )

            while True:
                raw = await channel.recv_text()
                self.wire_frames_observed += 1
                msg = ChatFrame.model_validate_json(raw)
                client = self.clients[username]

                if msg.kind == "join":
                    old_room = client.room
                    client.room = msg.room or "general"
                    await self._send_frame(
                        channel,
                        ChatFrame(
                            kind="system",
                            sender="server",
                            room=client.room,
                            body=f"Switched #{old_room} -> #{client.room}",
                        ),
                    )
                elif msg.kind == "who":
                    members = sorted(
                        c.username for c in self.clients.values() if c.room == client.room
                    )
                    await self._send_frame(
                        channel,
                        ChatFrame(
                            kind="who",
                            sender="server",
                            room=client.room,
                            body=", ".join(members),
                        ),
                    )
                elif msg.kind == "dm" and msg.recipient:
                    target = self.clients.get(msg.recipient)
                    if target is not None:
                        await self._send_frame(
                            target.channel,
                            msg.model_copy(update={"sender": username}),
                        )
                    else:
                        await self._send_frame(
                            channel,
                            ChatFrame(
                                kind="error",
                                sender="server",
                                body=f"User '{msg.recipient}' is not online.",
                            ),
                        )
                else:
                    out = ChatFrame(
                        kind="chat",
                        sender=username,
                        room=client.room,
                        body=msg.body,
                    )
                    await self._broadcast_room(client.room, out, exclude=username)
        except (asyncio.IncompleteReadError, ConnectionError, CryptoHandshakeError, ValueError):
            pass
        finally:
            if username and username in self.clients:
                left_room = self.clients[username].room
                del self.clients[username]
                await self._broadcast_room(
                    left_room,
                    ChatFrame(
                        kind="system",
                        sender="server",
                        room=left_room,
                        body=f"{username} disconnected",
                    ),
                )
            if channel is not None:
                await channel.close()
