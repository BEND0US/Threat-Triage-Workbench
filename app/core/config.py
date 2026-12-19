"""Resource limits, with validated overrides from the environment."""

import os
import re
from collections.abc import Mapping
from typing import TypeVar

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from app.core.errors import InputError

ENV_PREFIX = "TTW_"

T = TypeVar("T", bound=BaseModel)


def _load(cls: type[T], environ: Mapping[str, str] | None) -> T:
    env = os.environ if environ is None else environ
    values = {
        name: env[ENV_PREFIX + name.upper()]
        for name in cls.model_fields
        if ENV_PREFIX + name.upper() in env
    }
    try:
        return cls.model_validate(values)
    except ValidationError as exc:
        # Names only: the rejected value may be a secret.
        names = ", ".join(ENV_PREFIX + str(e["loc"][0]).upper() for e in exc.errors())
        raise InputError(f"invalid value in environment: {names}") from None


class Limits(BaseModel):
    """Upper bounds applied to every analysis. Each can be set as ``TTW_<NAME>``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_email_bytes: int = Field(default=25 * 1024 * 1024, ge=1, le=512 * 1024 * 1024)
    max_file_bytes: int = Field(default=100 * 1024 * 1024, ge=1, le=1024 * 1024 * 1024)
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    max_mime_parts: int = Field(default=500, ge=1, le=10_000)
    max_mime_depth: int = Field(default=20, ge=1, le=50)
    max_headers: int = Field(default=1_000, ge=1, le=10_000)
    max_urls: int = Field(default=1_000, ge=1, le=50_000)
    min_string_length: int = Field(default=6, ge=4, le=64)
    max_strings: int = Field(default=10_000, ge=1, le=200_000)
    max_yara_files: int = Field(default=1_000, ge=1, le=20_000)
    max_yara_file_bytes: int = Field(default=10 * 1024 * 1024, ge=1, le=100 * 1024 * 1024)
    max_text_length: int = Field(default=8_192, ge=256, le=65_536)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Limits":
        return _load(cls, environ)


class IntelSettings(BaseModel):
    """Lookup settings, each read from ``TTW_<NAME>``. Keys never appear in repr or logs."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    virustotal_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    # Defaults are the limits of the free plans (checked December 2026).
    virustotal_per_minute: int = Field(default=4, ge=1, le=100_000)
    virustotal_per_day: int = Field(default=500, ge=1, le=100_000_000)
    abuseipdb_per_day: int = Field(default=1_000, ge=1, le=100_000_000)
    abuseipdb_max_age_days: int = Field(default=30, ge=1, le=365)
    cache_ttl_hours: float = Field(default=24, gt=0, le=24 * 90)
    request_timeout_seconds: float = Field(default=20, gt=0, le=120)
    max_lookups: int = Field(default=25, ge=1, le=1_000)
    private_domains: tuple[str, ...] = ()

    @field_validator("virustotal_api_key", "otx_api_key", "abuseipdb_api_key", mode="before")
    @classmethod
    def _check_key(cls, value: object) -> object:
        if value is None or isinstance(value, SecretStr):
            return value
        text = str(value).strip()
        if not text:
            return None  # an empty variable means "not configured"
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,256}", text):
            raise ValueError("unexpected format")
        return SecretStr(text)

    @field_validator("private_domains", mode="before")
    @classmethod
    def _split_domains(cls, value: object) -> object:
        if isinstance(value, str):
            return tuple(d.strip().strip(".").lower() for d in value.split(",") if d.strip(" ."))
        return value

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "IntelSettings":
        return _load(cls, environ)
