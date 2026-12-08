"""Runtime settings for encrypted socket server and client."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class ChatConfig(BaseModel):
    """Network host, port, and framing guardrails."""

    host: str = "127.0.0.1"
    port: int = Field(default=9099, ge=0, le=65535)
    max_frame_bytes: int = Field(default=65536, ge=1024)

    @classmethod
    def from_env(cls) -> ChatConfig:
        """Load configuration from environment variables."""
        return cls(
            host=os.getenv("CHAT_HOST", "127.0.0.1"),
            port=int(os.getenv("CHAT_PORT", "9099")),
            max_frame_bytes=int(os.getenv("CHAT_MAX_FRAME_BYTES", "65536")),
        )
