"""Pydantic models for inbound messages (subset of opendpdp-schemas, v0.1)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PARTY = r"^(df|dp|sp|cm|bd):[a-z0-9][a-z0-9.-]*$"
ID = r"^[a-z][a-z0-9]*_[A-Za-z0-9_.-]{2,}$"
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")

RequestType = Literal[
    "erasure", "correction", "completion", "update", "consent_withdrawal_cease",
    "purpose_expiry_erasure", "access_inventory", "retention_hold", "retention_release",
]


def _ts(v: str) -> str:
    if not TS.match(v):
        raise ValueError("timestamp must be ISO 8601 with an explicit offset")
    datetime.fromisoformat(v.replace("Z", "+00:00"))
    return v


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Identity(Strict):
    type: Literal["email", "mobile", "customer_id", "account_id", "device_id", "other"]
    format: Literal["raw", "sha256"]
    value: str = Field(min_length=1)

    @model_validator(mode="after")
    def _hash(self) -> "Identity":
        if self.format == "sha256" and not re.fullmatch(r"[a-f0-9]{64}", self.value):
            raise ValueError("sha256 identity value must be 64 lowercase hex characters")
        return self


class Scope(Strict):
    purposes: Optional[list[str]] = None
    data_categories: Optional[list[str]] = None
    systems: Optional[list[str]] = None


class Change(Strict):
    field: str
    op: Literal["set", "unset"]
    value: Optional[str | int | bool] = None


class Payload(Strict):
    changes: list[Change] = Field(min_length=1)


class ConsentRef(Strict):
    artefact_id: str = Field(pattern=ID)
    status: Literal["withdrawn", "expired"]
    withdrawn_at: Optional[str] = None


class Retention(Strict):
    citation: str = Field(min_length=3)
    retain_until: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")


class DrppRequest(Strict):
    opendpdp_version: Literal["0.1"]
    request_id: str = Field(pattern=ID)
    parent_request_id: Optional[str] = Field(default=None, pattern=ID)
    fiduciary_id: str = Field(pattern=PARTY)
    processor_id: str = Field(pattern=PARTY)
    sender_id: Optional[str] = Field(default=None, pattern=PARTY)
    issued_at: str
    expires_at: str
    deadline_at: Optional[str] = None
    type: RequestType
    legal_basis: str = Field(min_length=3)
    subject_identities: list[Identity] = Field(min_length=1)
    principal_ref: Optional[str] = Field(default=None, pattern=r"^pr_[A-Za-z0-9_-]{4,}$")
    scope: Optional[Scope] = None
    payload: Optional[Payload] = None
    consent_ref: Optional[ConsentRef] = None
    then: Optional[Literal["stop_only", "erase_unless_retention_required"]] = None
    retention: Optional[Retention] = None
    hold_ref: Optional[str] = Field(default=None, pattern=ID)
    cascade: bool = True
    status_callback_urls: list[str] = Field(default_factory=list, max_length=3)

    @field_validator("issued_at", "expires_at", "deadline_at")
    @classmethod
    def _check_ts(cls, v: Optional[str]) -> Optional[str]:
        return v if v is None else _ts(v)

    @model_validator(mode="after")
    def _conditional(self) -> "DrppRequest":
        if self.type in ("correction", "completion", "update") and self.payload is None:
            raise ValueError(f"{self.type} requires payload")
        if self.type == "consent_withdrawal_cease":
            if not self.scope or not self.scope.purposes or self.then is None:
                raise ValueError("consent_withdrawal_cease requires scope.purposes and then")
        if self.type == "retention_hold" and self.retention is None:
            raise ValueError("retention_hold requires retention")
        if self.type == "retention_release" and self.hold_ref is None:
            raise ValueError("retention_release requires hold_ref")
        return self

    @property
    def sender(self) -> str:
        return self.sender_id or self.fiduciary_id


class CmNotification(Strict):
    notification_id: str = Field(pattern=ID)
    cm_id: str = Field(pattern=PARTY)
    sender_id: Optional[str] = Field(default=None, pattern=PARTY)
    event: Literal["consent.given", "consent.denied", "consent.withdrawn", "consent.expired"]
    artefact_id: str = Field(pattern=ID)
    artefact_version: Optional[int] = Field(default=None, ge=1)
    principal_ref: Optional[str] = Field(default=None, pattern=r"^pr_[A-Za-z0-9_-]{4,}$")
    cm_handle: Optional[str] = None
    purposes: list[str] = Field(min_length=1)
    at: str
    sequence: int = Field(ge=1)

    @field_validator("at")
    @classmethod
    def _check_at(cls, v: str) -> str:
        return _ts(v)

    @property
    def sender(self) -> str:
        return self.sender_id or self.cm_id
