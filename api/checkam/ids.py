"""Identifiers. One place says how they are made and what a valid one looks like."""
import re
import uuid

CHECK_ID = r"C-[0-9a-f]{8,16}"  # 16 digits are issued now; the 8-digit ids issued before are still valid


def new_check_id() -> str:
    """64 random bits. With 8 hex digits two people's checks could collide and one record replace the other."""
    return "C-" + uuid.uuid4().hex[:16]


def new_id(prefix: str) -> str:
    return f"{prefix}-" + uuid.uuid4().hex[:12]
