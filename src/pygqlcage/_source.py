"""Safe byte and Unicode input coercion."""
from __future__ import annotations

from typing import Any, Tuple

from .errors import PYGQLCAGE_ERROR_CODES as ERROR
from .errors import GqlCageError


def scan_utf8_size(text: str) -> int:
    """Return the UTF-8 byte length and reject unpaired surrogates."""

    size = 0
    for character in text:
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise GqlCageError(
                ERROR["INVALID_UNICODE"],
                "input contains an unpaired Unicode surrogate",
                {"codepoint": codepoint},
            )
        if codepoint < 0x80:
            size += 1
        elif codepoint < 0x800:
            size += 2
        elif codepoint < 0x10000:
            size += 3
        else:
            size += 4
    return size


def coerce_graphql_source(source: Any, max_bytes: int) -> Tuple[str, int]:
    """Return source text and byte length without unbounded copies.

    bytes-like inputs are size-checked before any copy is made. Released
    memoryviews and Unicode failures are converted to typed pygqlcage errors.

    For ``str`` input this is the single UTF-8 sizing pass: callers must not
    pre-scan with ``scan_utf8_size`` on the success path. ``MAX_BYTES`` errors
    publish the measured size as ``details["actual"]`` so audit error reports
    can reuse it without a second scan.
    """

    if type(source) is str:
        byte_count = scan_utf8_size(source)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL input exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        return source, byte_count

    if type(source) is bytes:
        byte_count = len(source)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL input exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        data = source
    elif type(source) is bytearray:
        byte_count = len(source)
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL input exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        data = bytes(source)
    elif isinstance(source, memoryview):
        try:
            byte_count = int(source.nbytes)
        except (ValueError, TypeError, NotImplementedError):
            raise GqlCageError(ERROR["INVALID_INPUT"], "memoryview input is no longer readable")
        if byte_count > max_bytes:
            raise GqlCageError(ERROR["MAX_BYTES"], "GraphQL input exceeds max_bytes", {"limit": max_bytes, "actual": byte_count})
        try:
            data = source.tobytes()
        except (ValueError, TypeError, NotImplementedError):
            raise GqlCageError(ERROR["INVALID_INPUT"], "memoryview input is no longer readable")
    else:
        raise GqlCageError(ERROR["INVALID_INPUT"], "GraphQL input must be str, bytes, bytearray, or memoryview")

    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise GqlCageError(
            ERROR["INVALID_UTF8"],
            "GraphQL input is not valid UTF-8",
            {"position": error.start},
        )
    scan_utf8_size(text)
    return text, byte_count
