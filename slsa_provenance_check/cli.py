import hashlib
import sys
from typing import Dict, List, Optional, Tuple

from .checks import (builder_level, policy_findings, shape_findings, subject_findings, type_findings, unwrap)
from .model import InputError, Policy, decode_object, parse_digest, parse_policy
from .rules import MAX_BYTES, NOTE, OPTIONS, USAGE


def parse_args(argv: List[str]) -> Optional[Dict[str, str]]:
    opts: Dict[str, str] = {}
    i = 0
    while i < len(argv):
        name = argv[i]
        if name not in OPTIONS or name in opts or i + 1 >= len(argv):
            return None
        value = argv[i + 1]
        if value == "" or value.startswith("--"):
            return None
        opts[name] = value
        i += 2
    if "--statement" not in opts or "--policy" not in opts:
        return None
    if ("--artifact" in opts) == ("--digest" in opts):
        return None
    if opts["--statement"] == "-" and opts["--policy"] == "-":
        return None
    if opts.get("--artifact") == "-":
        return None
    return opts


def read_input(path: str) -> bytes:
    try:
        if path == "-":
            return sys.stdin.buffer.read(MAX_BYTES + 1)
        with open(path, "rb") as fh:
            return fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read the file")


def hash_file(path: str) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(65536)
            while chunk:
                digest.update(chunk)
                chunk = fh.read(65536)
    except OSError:
        raise InputError("cannot read the file")
    return digest.hexdigest()


def evaluate(statement_data: bytes, digest: str, policy: Policy) -> Tuple[List[str], Optional[int]]:
    stmt, findings = unwrap(decode_object(statement_data))
    findings = findings + type_findings(stmt) + subject_findings(stmt, digest) + shape_findings(stmt)
    level = builder_level(stmt, policy)
    return findings + policy_findings(stmt, policy, level), level


def report(findings: List[str], level: Optional[int]) -> str:
    lines = list(findings)
    if level is not None:
        lines.append("builder_level=%d" % level)
    lines.append(NOTE)
    return "".join(x + chr(10) for x in lines)


def main(argv: List[str]) -> int:
    opts = parse_args(argv)
    if opts is None:
        sys.stderr.write(USAGE + chr(10))
        return 2
    where = ""
    try:
        where = "--statement"
        statement_data = read_input(opts["--statement"])
        if "--artifact" in opts:
            where = "--artifact"
            digest = hash_file(opts["--artifact"])
        else:
            where = "--digest"
            digest = parse_digest(opts["--digest"])
        where = "--policy"
        policy = parse_policy(read_input(opts["--policy"]))
        where = "--statement"
        findings, level = evaluate(statement_data, digest, policy)
    except InputError as exc:
        sys.stderr.write("error: %s: %s%s" % (where, exc, chr(10)))
        return 2
    sys.stdout.write(report(findings, level))
    return 1 if findings else 0
