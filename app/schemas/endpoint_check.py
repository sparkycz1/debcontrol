"""Validation for creating/editing an `EndpointCheck` — one schema shared by
the web form (`app/web/routes/checks.py`) and the REST API
(`app/web/routes/api_v1_checks.py`)."""

from __future__ import annotations

import uuid
from datetime import date

from pydantic import BaseModel, Field, model_validator

from app.db.models.endpoint_check import CHECK_KINDS, SERVER_ONLY_KINDS
from app.services.domain_expiry import normalize as normalize_domain
from app.services.endpoint_checks import validate_target

# A registry is asked once a day.
DOMAIN_INTERVAL_SECONDS = 86400


class EndpointCheckSave(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: str
    # Required for every kind but "push", which has no target.
    target: str = Field(default="", max_length=500)
    expected_status: int | None = Field(default=None, ge=100, le=599)
    expected_body: str | None = Field(default=None, max_length=200)
    unexpected_body: str | None = Field(default=None, max_length=200)
    json_path: str | None = Field(default=None, max_length=200)
    json_expected: str | None = Field(default=None, max_length=200)
    max_latency_ms: int | None = Field(default=None, ge=1, le=600000)
    sla_target_percent: float | None = Field(default=None, gt=0, le=100)
    verify_tls: bool = True
    interval_seconds: int = Field(default=300, ge=30, le=86400)
    timeout_seconds: int = Field(default=10, ge=1, le=60)
    cert_warn_days: int = Field(default=14, ge=0, le=365)
    # Domain checks: the date for a registry that doesn't publish it.
    domain_expires_on: date | None = None
    enabled: bool = True
    # None = run from the debcontrol server; a machine's id = from it.
    source_machine_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _check_kind_and_target(self) -> EndpointCheckSave:
        self.name = self.name.strip()
        self.target = self.target.strip()
        if self.kind not in CHECK_KINDS:
            raise ValueError("Unknown check type.")
        if self.kind == "push":
            self.target = ""
        error = validate_target(self.kind, self.target)
        if error:
            raise ValueError(error)
        if self.kind == "domain":
            self.target = normalize_domain(self.target) or self.target
            self.interval_seconds = DOMAIN_INTERVAL_SECONDS
            self.max_latency_ms = None
        else:
            self.domain_expires_on = None
        if self.kind in SERVER_ONLY_KINDS and self.source_machine_id is not None:
            raise ValueError(
                f"A {self.kind.upper()} check runs from the debcontrol server only."
            )
        self.expected_body = (self.expected_body or "").strip() or None
        self.unexpected_body = (self.unexpected_body or "").strip() or None
        self.json_path = (self.json_path or "").strip() or None
        self.json_expected = (self.json_expected or "").strip() or None
        if self.json_path is None:
            self.json_expected = None
        if self.kind != "http":
            # Body/status assertions only mean something for HTTP — except
            # a DNS check's expected address and the text an SSH banner must
            # contain, both kept in `expected_body`.
            self.expected_status = None
            if self.kind not in ("dns", "ssh"):
                self.expected_body = None
            self.unexpected_body = None
            self.json_path = None
            self.json_expected = None
        return self
