"""Deterministic scan timestamps.

Reports and machine-readable outputs repeat byte-for-byte when the scan is
given a fixed time: an explicit ``--timestamp`` or the reproducible-builds
variable ``SOURCE_DATE_EPOCH``.  Without either the current UTC time is used.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone


def parse(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {value!r}; expected ISO 8601") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def resolve(value: str | datetime | None = None) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if value:
        return parse(value)
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch:
        try:
            return datetime.fromtimestamp(int(epoch), timezone.utc)
        except (ValueError, OverflowError, OSError) as exc:
            raise ValueError(f"invalid SOURCE_DATE_EPOCH {epoch!r}") from exc
    return datetime.now(timezone.utc)


def iso(value: str | datetime | None = None) -> str:
    return resolve(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def human(value: str | datetime | None = None) -> str:
    return resolve(value).strftime("%Y-%m-%d %H:%M UTC")


def date(value: str | datetime | None = None) -> str:
    return resolve(value).strftime("%Y-%m-%d")
