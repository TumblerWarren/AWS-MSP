"""Shared helpers for the immutable approval records stored in S3."""

import json
import logging

from fastapi import HTTPException

logger = logging.getLogger(__name__)


def approval_storage_error(error: Exception) -> HTTPException:
    logger.error("Approval storage request failed", exc_info=error)
    return HTTPException(502, {"code": "approval_storage_failed", "message": "Could not access approval storage."})


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
