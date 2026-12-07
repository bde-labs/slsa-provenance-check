import datetime
from typing import Dict, List, Optional, Tuple

from .model import Policy, decode_payload, dig, same
from .rules import MAX_SHOWN, PAYLOAD_TYPE, PREDICATE_TYPE, STATEMENT_TYPE

BUILD_TYPE_PATH = ["predicate", "buildDefinition", "buildType"]
EXTERNAL_PATH = ["predicate", "buildDefinition", "externalParameters"]
INTERNAL_PATH = ["predicate", "buildDefinition", "internalParameters"]
BUILDER_PATH = ["predicate", "runDetails", "builder", "id"]
META_PATH = ["predicate", "runDetails", "metadata"]


def show(value: object) -> str:
    if not isinstance(value, str):
        return "(not text)"
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in value)
    return text if len(text) <= MAX_SHOWN else text[:MAX_SHOWN] + "..."


def is_envelope(doc: Dict[str, object]) -> bool:
    return "payload" in doc or "payloadType" in doc or "signatures" in doc


def envelope_findings(doc: Dict[str, object]) -> List[str]:
    out: List[str] = []
    kind = doc.get("payloadType")
    if kind != PAYLOAD_TYPE:
        out.append("payload-type: payloadType must be %s, found %s" % (PAYLOAD_TYPE, show(kind) if kind is not None else "nothing"))
    sigs = doc.get("signatures")
    if not isinstance(sigs, list):
        out.append("signature-count: signatures must be a list with exactly 1 entry")
    elif len(sigs) != 1:
        out.append("signature-count: expected exactly 1 entry, found %d" % len(sigs))
    return out


def unwrap(doc: Dict[str, object]) -> Tuple[Dict[str, object], List[str]]:
    if not is_envelope(doc):
        return doc, []
    return decode_payload(doc.get("payload")), envelope_findings(doc)


def type_findings(stmt: Dict[str, object]) -> List[str]:
    out: List[str] = []
    if stmt.get("_type") != STATEMENT_TYPE:
        out.append("statement-type: _type must be %s, found %s" % (STATEMENT_TYPE, show(stmt.get("_type")) if "_type" in stmt else "nothing"))
    if stmt.get("predicateType") != PREDICATE_TYPE:
        out.append("predicate-type: predicateType must be %s, found %s" % (PREDICATE_TYPE, show(stmt.get("predicateType")) if "predicateType" in stmt else "nothing"))
    return out


def subject_findings(stmt: Dict[str, object], digest: str) -> List[str]:
    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or len(subjects) == 0:
        return ["subject-empty: subject must be a non-empty list"]
    out: List[str] = []
    matched = False
    for index, item in enumerate(subjects):
        table = item.get("digest") if isinstance(item, dict) else None
        if not isinstance(table, dict) or len(table) == 0:
            out.append("subject-no-digest: subject[%d] has no digest object" % index)
            continue
        value = table.get("sha256")
        if isinstance(value, str) and value.lower() == digest:
            matched = True
    if not matched:
        out.append("subject-missing: no subject lists sha256 %s" % digest)
    return out


def valid_time(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 20 or not value.isascii():
        return False
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def shape_findings(stmt: Dict[str, object]) -> List[str]:
    out: List[str] = []
    for path in (BUILD_TYPE_PATH, BUILDER_PATH):
        value = dig(stmt, path)
        if not isinstance(value, str) or value == "":
            out.append("missing-field: %s is missing, null, empty or not text" % ".".join(path))
    external = dig(stmt, EXTERNAL_PATH)
    if not isinstance(external, dict):
        out.append("missing-field: %s is missing, null or not an object" % ".".join(EXTERNAL_PATH))
    for key in ("startedOn", "finishedOn"):
        value = dig(stmt, META_PATH + [key])
        if value is not None and not valid_time(value):
            out.append("bad-timestamp: %s.%s must look like YYYY-MM-DDThh:mm:ssZ" % (".".join(META_PATH), key))
    internal = dig(stmt, INTERNAL_PATH)
    if isinstance(external, dict) and isinstance(internal, dict):
        for name in external:
            if name in internal:
                out.append("shared-parameter-name: %s is in externalParameters and internalParameters" % show(name))
    return out


def builder_level(stmt: Dict[str, object], policy: Policy) -> Optional[int]:
    ident = dig(stmt, BUILDER_PATH)
    if not isinstance(ident, str) or ident == "":
        return None
    return policy.builders.get(ident, 1)


def policy_findings(stmt: Dict[str, object], policy: Policy, level: Optional[int]) -> List[str]:
    out: List[str] = []
    if level is not None and level < policy.min_level:
        out.append("level-too-low: builder level %d is below minLevel %d" % (level, policy.min_level))
    kind = dig(stmt, BUILD_TYPE_PATH)
    if isinstance(kind, str) and kind != "" and kind != policy.build_type:
        out.append("build-type: buildType is %s, policy wants %s" % (show(kind), show(policy.build_type)))
    external = dig(stmt, EXTERNAL_PATH)
    if isinstance(external, dict):
        for name, value in external.items():
            if name not in policy.parameters:
                out.append("unexpected-external-parameter: %s is not in the policy" % show(name))
            elif not any(same(value, ok) for ok in policy.parameters[name]):
                out.append("external-parameter-value: %s has a value the policy does not allow" % show(name))
        for name in policy.parameters:
            if name not in external:
                out.append("missing-external-parameter: %s is in the policy but not in the statement" % show(name))
    return out
