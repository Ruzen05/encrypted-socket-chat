"""Pydantic wire message models and cryptographic session metadata."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field


class ChatFrame(BaseModel):
    """Decrypted application-layer chat or control packet."""

    kind: Literal["chat", "dm", "system", "join", "who", "error"]
    sender: str
    room: str = "general"
    recipient: str | None = None
    body: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ServerIdentity(BaseModel):
    """Public Ed25519 identity fingerprint advertised during key exchange."""

    fingerprint: str
    ed25519_public_b64: str
