"""Typer + Rich CLI for running encrypted socket chat server, client, or loopback demo."""

from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console

from encrypted_socket_chat.services.client import EncryptedChatClient
from encrypted_socket_chat.services.server import EncryptedChatServer

app = typer.Typer(
    name="enc-chat",
    help="Encrypted asyncio socket chat with X25519 key exchange and ChaCha20-Poly1305.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 9099,
) -> None:
    """Start the encrypted TCP chat server and print its Ed25519 identity fingerprint."""
    server = EncryptedChatServer(host=host, port=port)

    async def _run() -> None:
        bound_port = await server.start()
        console.print(
            f"[green]Encrypted chat server listening on {host}:{bound_port}[/green]\n"
            f"Server Ed25519 Fingerprint: [cyan]{server.fingerprint}[/cyan]"
        )
        try:
            await asyncio.Event().wait()
        finally:
            await server.stop()

    asyncio.run(_run())


@app.command()
def connect(
    username: Annotated[str, typer.Option("-u", "--username")] = "alice",
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 9099,
    room: Annotated[str, typer.Option()] = "general",
    fingerprint: Annotated[str | None, typer.Option("--fingerprint")] = None,
    message: Annotated[str | None, typer.Option("-m", "--message")] = None,
) -> None:
    """Connect to an encrypted chat server cleanly."""

    async def _client() -> None:
        cli = EncryptedChatClient(
            username=username,
            host=host,
            port=port,
            room=room,
            expected_fingerprint=fingerprint,
        )
        welcome = await cli.connect()
        console.print(f"[green]{welcome.body}[/green]")
        if message:
            await cli.send_chat(message)
            console.print(f"Sent encrypted message: {message}")
        await cli.close()

    asyncio.run(_client())


@app.command()
def demo() -> None:
    """Run a live local loopback Alice <-> Bob X25519 + ChaCha20-Poly1305 chat session."""

    async def _demo() -> None:
        srv = EncryptedChatServer(host="127.0.0.1", port=0)
        port = await srv.start()
        alice = EncryptedChatClient(
            "alice", "127.0.0.1", port, expected_fingerprint=srv.fingerprint
        )
        bob = EncryptedChatClient("bob", "127.0.0.1", port, expected_fingerprint=srv.fingerprint)

        await alice.connect()
        await bob.connect()
        # Drain Bob join notification on Alice's channel
        join_notice = await alice.receive_one()
        console.print(f"[dim]{join_notice.body}[/dim]")

        await alice.send_chat("Hello Bob over X25519 + ChaCha20-Poly1305!")
        received = await bob.receive_one()
        console.print(f"[cyan]{received.sender}[/cyan] -> bob: {received.body}")

        await bob.send_chat("/dm alice Top secret direct reply!")
        dm = await alice.receive_one()
        console.print(f"[magenta]DM {dm.sender}[/magenta] -> alice: {dm.body}")

        await alice.close()
        await bob.close()
        await srv.stop()

    asyncio.run(_demo())
