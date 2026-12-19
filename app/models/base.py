"""Primitives shared by all model sections."""

import hashlib
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IndicatorType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    FILE_HASH = "file_hash"


class FileHashes(Model):
    md5: str
    sha1: str
    sha256: str

    @classmethod
    def of(cls, data: bytes) -> "FileHashes":
        # MD5 and SHA-1 are for lookups in threat intelligence sources only.
        return cls(
            md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
            sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
        )
