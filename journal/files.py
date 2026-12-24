"""Helpers for evidence files."""

import hashlib
import re
from pathlib import PurePosixPath
from uuid import uuid4

MAX_BYTES = 50 * 1024 * 1024


def evidence_path(instance, filename):
    """Store under a random name. The uploaded name never becomes part of a path."""
    suffix = PurePosixPath(filename).suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,8}", suffix):
        suffix = ""
    return f"evidence/{uuid4().hex}{suffix}"


def sha256_of(upload):
    digest = hashlib.sha256()
    for chunk in upload.chunks():
        digest.update(chunk)
    return digest.hexdigest()


def image_type(head):
    """Content type for the image formats that are safe to show in the browser.

    It reads the first bytes, so renaming page.html to shot.png changes nothing.
    SVG is left out on purpose because it can carry script.
    """
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    return None
