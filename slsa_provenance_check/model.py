import base64
import binascii
import json
from decimal import Decimal
from typing import Dict, List, NamedTuple, Optional, Tuple

from .rules import MAX_BYTES, POLICY_KEYS

# Reject depth above 960 before json.loads.
# 960 still parses on Python 3.9, 3.11, and 3.12 from a short script and from unittest.
# Brackets inside a string do not count.
# json.loads does not change the process recursion limit.
MAX_JSON_DEPTH = 960


class InputError(Exception):
    pass


class Policy(NamedTuple):
    builders: Dict[str, int]
    build_type: str
    parameters: Dict[str, List[object]]
    min_level: int


def _pairs(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    out: Dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("repeated key")
        out[key] = value
    return out


def _constant(name: str) -> object:
    raise ValueError("not a JSON number")


def _container_depth(text: str) -> int:
    depth = 0
    max_depth = 0
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif char in "]}" and depth:
            depth -= 1
    return max_depth


def _loads(text: str) -> object:
    return json.loads(text, object_pairs_hook=_pairs, parse_float=Decimal, parse_constant=_constant)


def decode_json(data: bytes) -> object:
    if len(data) == 0:
        raise InputError("empty")
    if len(data) > MAX_BYTES:
        raise InputError("over 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("not UTF-8")
    if _container_depth(text) > MAX_JSON_DEPTH:
        raise InputError("nested too deeply")
    try:
        return _loads(text)
    except RecursionError:
        raise InputError("nested too deeply")
    except ValueError as exc:
        if str(exc) == "repeated key":
            raise InputError("repeated key")
        if str(exc) == "not a JSON number":
            raise InputError("NaN or Infinity is not allowed")
        raise InputError("not valid JSON")


def decode_object(data: bytes) -> Dict[str, object]:
    value = decode_json(data)
    if not isinstance(value, dict):
        raise InputError("not a JSON object")
    return value


def decode_payload(text: object) -> Dict[str, object]:
    if not isinstance(text, str):
        raise InputError("payload is missing or not text")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        raise InputError("payload is not valid base64")
    try:
        return decode_object(raw)
    except InputError as exc:
        raise InputError("payload: %s" % exc)


def is_level(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value in (1, 2, 3)


def parse_policy(data: bytes) -> Policy:
    doc = decode_object(data)
    for key in doc:
        if key not in POLICY_KEYS:
            raise InputError("unknown policy key")
    for key in POLICY_KEYS:
        if key not in doc:
            raise InputError("missing policy key " + key)
    builders: Dict[str, int] = {}
    listed = doc["trustedBuilders"]
    if not isinstance(listed, list):
        raise InputError("trustedBuilders is not a list")
    for item in listed:
        if not isinstance(item, dict) or set(item) != {"id", "level"}:
            raise InputError("a trusted builder needs exactly id and level")
        ident, level = item["id"], item["level"]
        if not isinstance(ident, str) or ident == "":
            raise InputError("a builder id is empty or not text")
        if not is_level(level):
            raise InputError("a builder level is not 1, 2 or 3")
        if ident in builders:
            raise InputError("a builder id is listed twice")
        builders[ident] = int(level)  # type: ignore[call-overload]
    build_type = doc["buildType"]
    if not isinstance(build_type, str) or build_type == "":
        raise InputError("buildType is empty or not text")
    params = doc["externalParameters"]
    if not isinstance(params, dict):
        raise InputError("externalParameters is not an object")
    allowed: Dict[str, List[object]] = {}
    for name, values in params.items():
        if not isinstance(values, list):
            raise InputError("an allowed-value list is not a list")
        allowed[name] = values
    min_level = doc["minLevel"]
    if not is_level(min_level):
        raise InputError("minLevel is not 1, 2 or 3")
    return Policy(builders, build_type, allowed, int(min_level))  # type: ignore[call-overload]


def parse_digest(text: str) -> str:
    alg, _, hexed = text.partition(":")
    if alg != "sha256" or len(hexed) != 64 or any(c not in "0123456789abcdefABCDEF" for c in hexed):
        raise InputError("expected sha256: followed by 64 hex digits")
    return hexed.lower()


def same(a: object, b: object) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, Decimal)) and isinstance(b, (int, Decimal)):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if a is None and b is None:
        return True
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(same(a[k], b[k]) for k in a)
    return False


def dig(doc: object, keys: List[str]) -> Optional[object]:
    cur: object = doc
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur
