"""Hash computation: SHA256, MD5, SHA1, ssdeep (optional), TLSH (optional)."""

from __future__ import annotations

import hashlib
import logging

logger = logging.getLogger(__name__)


def compute_all_hashes(data: bytes) -> dict[str, str | None]:
    """Compute all available hashes for raw binary data.

    Always computes SHA256, MD5, SHA1.
    Optionally computes ssdeep and TLSH if the libraries are installed.
    """
    result: dict[str, str | None] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "ssdeep": None,
        "tlsh": None,
    }

    # ssdeep — optional fuzzy hashing
    try:
        import ssdeep as _ssdeep  # type: ignore[import-untyped]

        result["ssdeep"] = _ssdeep.hash(data)
    except ImportError:
        logger.debug("ssdeep not installed, skipping fuzzy hash")
    except Exception:
        logger.warning("ssdeep computation failed", exc_info=True)

    # TLSH — optional locality-sensitive hashing
    try:
        import tlsh as _tlsh  # type: ignore[import-untyped]

        h = _tlsh.hash(data)
        if h and h != "TNULL":
            result["tlsh"] = h
    except ImportError:
        logger.debug("tlsh not installed, skipping TLSH hash")
    except Exception:
        logger.warning("TLSH computation failed", exc_info=True)

    return result


def fuzzy_match(hash_a: str, hash_b: str, threshold: float = 0.8) -> float:
    """Compare two ssdeep hashes, return similarity score 0.0-1.0."""
    try:
        import ssdeep as _ssdeep  # type: ignore[import-untyped]

        score = _ssdeep.compare(hash_a, hash_b)
        return score / 100.0
    except ImportError:
        logger.warning("ssdeep not installed, cannot compare fuzzy hashes")
        return 0.0


def tlsh_distance(hash_a: str, hash_b: str) -> int:
    """Compute TLSH distance between two hashes. Lower = more similar."""
    try:
        import tlsh as _tlsh  # type: ignore[import-untyped]

        return _tlsh.diff(hash_a, hash_b)
    except ImportError:
        logger.warning("tlsh not installed, cannot compute distance")
        return 9999
