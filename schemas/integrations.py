"""Pydantic contracts for integration APIs.

Secrets use SecretStr so accidental model serialization cannot expose plaintext.
"""

from typing import Any
from pydantic import BaseModel, Field, SecretStr


class IntegrationConfigRequest(BaseModel):
    provider: str = Field(min_length=1, max_length=80)
    api_key: SecretStr
    base_url: str | None = Field(default=None, max_length=500)
    enabled: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)
