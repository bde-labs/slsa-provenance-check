import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import threading
import unittest
from typing import Dict, List, Optional, Union

from slsa_provenance_check.checks import show
from slsa_provenance_check.cli import evaluate, main
from slsa_provenance_check.model import InputError, Policy, decode_json, parse_digest, parse_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACT = b"invented artifact bytes" + bytes([10])
DIGEST = hashlib.sha256(ARTIFACT).hexdigest()
BUILDER = "https://builders.example.com/trusted-runner/v2"
UNLISTED = "https://builders.example.com/unknown-runner/v9"

GOOD: Dict[str, object] = {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": [{"name": "tool.tar", "digest": {"sha256": DIGEST}}],
    "predicateType": "https://slsa.dev/provenance/v1",
    "predicate": {
        "buildDefinition": {
            "buildType": "https://builds.example.com/make-tarball/v1",
            "externalParameters": {"repository": "https://git.example.com/demo/tool", "ref": "refs/heads/main", "flag": True},
            "internalParameters": {"runner": "pool-a"},
        },
        "runDetails": {"builder": {"id": BUILDER}, "metadata": {"startedOn": "2026-11-02T14:30:00Z"}},
    },
}
POLICY: Dict[str, object] = {
    "trustedBuilders": [{"id": BUILDER, "level": 3}, {"id": "https://builders.example.com/basic-runner/v1", "level": 1}],
    "buildType": "https://builds.example.com/make-tarball/v1",
    "externalParameters": {"repository": ["https://git.example.com/demo/tool"], "ref": ["refs/heads/main", "refs/tags/v1"], "flag": [True]},
    "minLevel": 2,
}


def enc(doc: object) -> bytes:
    return json.dumps(doc).encode("utf-8")


def policy_of(**changes: object) -> Policy:
    doc = copy.deepcopy(POLICY)
    doc.update(changes)
    return parse_policy(enc(doc))


def stmt_with(path: List[str], value: object) -> Dict[str, object]:
    doc = copy.deepcopy(GOOD)
    cur = doc
    for key in path[:-1]:
        cur = cur[key]  # type: ignore[assignment]
    if value is KeyError:
        del cur[path[-1]]  # type: ignore[attr-defined]
    else:
        cur[path[-1]] = value  # type: ignore[index]
    return doc


def rules_of(doc: object, policy: Optional[Policy] = None, digest: str = DIGEST) -> List[str]:
    findings, _ = evaluate(enc(doc), digest, policy or policy_of())
    return [x.split(":")[0] for x in findings]


def envelope(stmt: object, **changes: object) -> Dict[str, object]:
    doc: Dict[str, object] = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(enc(stmt)).decode("ascii"),
        "signatures": [{"keyid": "k", "sig": "c2ln"}],
    }
    doc.update(changes)
    return doc


def run(args: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("utf-8")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


def sample_text(name: str) -> str:
    with open(sample(name), encoding="utf-8") as fh:
        return fh.read()


def input_error(fn: object, *args: object) -> str:
    try:
        fn(*args)  # type: ignore[operator]
    except InputError as exc:
        return str(exc)
    return "no error"


class SlsaProvenanceCheckTest(unittest.TestCase):
    def test_clean_statement_and_envelope_pass(self) -> None:
        self.assertEqual(rules_of(GOOD), [])
        self.assertEqual(rules_of(envelope(GOOD)), [])
        code, out, err = run(["--statement", "-", "--digest", "sha256:" + DIGEST.upper(), "--policy", sample("policy.json")], sample_text("statement_clean.json"))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[0], "builder_level=3")

    def test_envelope_rules(self) -> None:
        self.assertEqual(rules_of(envelope(GOOD, payloadType="text/plain")), ["payload-type"])
        self.assertEqual(rules_of(envelope(GOOD, signatures=[])), ["signature-count"])
        self.assertEqual(rules_of(envelope(GOOD, signatures=[{}, {}])), ["signature-count"])
        self.assertEqual(rules_of(envelope(GOOD, signatures="x")), ["signature-count"])
        bad = envelope(GOOD)
        del bad["payloadType"]
        self.assertEqual(rules_of(bad), ["payload-type"])
        self.assertEqual(rules_of(stmt_with(["_type"], "https://in-toto.io/Statement/v0.1")), ["statement-type"])
        self.assertEqual(rules_of(stmt_with(["predicateType"], "https://slsa.dev/provenance/v1/")), ["predicate-type"])
        self.assertEqual(rules_of(stmt_with(["_type"], KeyError)), ["statement-type"])

    def test_subject_rules(self) -> None:
        self.assertEqual(rules_of(stmt_with(["subject"], [])), ["subject-empty"])
        self.assertEqual(rules_of(stmt_with(["subject"], "x")), ["subject-empty"])
        self.assertEqual(rules_of(stmt_with(["subject"], [{"name": "a"}, {"name": "b", "digest": {"sha256": DIGEST}}])), ["subject-no-digest"])
        self.assertEqual(rules_of(stmt_with(["subject"], [{"digest": {"sha256": "0" * 64}}])), ["subject-missing"])
        self.assertEqual(rules_of(stmt_with(["subject"], [{"digest": {"sha512": DIGEST}}])), ["subject-missing"])
        self.assertEqual(rules_of(stmt_with(["subject"], [{"digest": {"sha256": DIGEST.upper()}}])), [])
        self.assertEqual(rules_of(stmt_with(["subject"], ["x", {"digest": {"sha256": DIGEST}}])), ["subject-no-digest"])

    def test_shape_rules(self) -> None:
        build = ["predicate", "buildDefinition"]
        for value in (KeyError, None, "", 5):
            with self.subTest(value=value):
                self.assertEqual(rules_of(stmt_with(build + ["buildType"], value), policy_of()), ["missing-field"])
        self.assertEqual(rules_of(stmt_with(["predicate", "runDetails", "builder", "id"], "")), ["missing-field", ])
        self.assertEqual(rules_of(stmt_with(build + ["externalParameters"], None)), ["missing-field"])
        self.assertEqual(rules_of(stmt_with(build + ["externalParameters"], ["a"])), ["missing-field"])
        self.assertEqual(rules_of(stmt_with(["predicate"], [])), ["missing-field", "missing-field", "missing-field"])
        meta = ["predicate", "runDetails", "metadata"]
        for bad in ("2026-11-02 14:30:00", "2026-11-02T14:30:00", "2026-13-02T14:30:00Z", "2026-11-02T14:30:00+00:00", 5):
            with self.subTest(bad=bad):
                self.assertEqual(rules_of(stmt_with(meta + ["startedOn"], bad)), ["bad-timestamp"])
        self.assertEqual(rules_of(stmt_with(meta + ["finishedOn"], "2026-11-02T14:35:10Z")), [])
        self.assertEqual(rules_of(stmt_with(meta + ["finishedOn"], None)), [])
        self.assertEqual(rules_of(stmt_with(build + ["internalParameters"], {"ref": "x", "flag": 1, "other": 2})), ["shared-parameter-name", "shared-parameter-name"])

    def test_unrecognized_fields_are_ignored(self) -> None:
        doc = copy.deepcopy(GOOD)
        doc["legacyField"] = {"anything": [1, 2]}
        doc["predicate"]["extra"] = "x"  # type: ignore[index]
        doc["predicate"]["runDetails"]["metadata"]["note"] = "y"  # type: ignore[index]
        doc["subject"][0]["annotations"] = {"a": "b"}  # type: ignore[index]
        self.assertEqual(rules_of(doc), [])
        old = copy.deepcopy(doc)
        old["predicate"]["buildDefinition"]["resolvedDependencies"] = [{"uri": "git+https://git.example.com/x"}]  # type: ignore[index]
        self.assertEqual(rules_of(old), [])

    def test_builder_level_rules(self) -> None:
        findings, level = evaluate(enc(GOOD), DIGEST, policy_of())
        self.assertEqual((findings, level), ([], 3))
        unlisted = stmt_with(["predicate", "runDetails", "builder", "id"], UNLISTED)
        self.assertEqual(evaluate(enc(unlisted), DIGEST, policy_of(minLevel=1)), ([], 1))
        self.assertEqual(rules_of(unlisted), ["level-too-low"])
        low = stmt_with(["predicate", "runDetails", "builder", "id"], "https://builders.example.com/basic-runner/v1")
        findings, level = evaluate(enc(low), DIGEST, policy_of())
        self.assertEqual((level, [x.split(":")[0] for x in findings]), (1, ["level-too-low"]))
        self.assertEqual(rules_of(GOOD, policy_of(minLevel=3)), [])
        self.assertEqual(evaluate(enc(stmt_with(["predicate", "runDetails", "builder"], {})), DIGEST, policy_of())[1], None)

    def test_policy_parameter_rules(self) -> None:
        build = ["predicate", "buildDefinition", "externalParameters"]
        self.assertEqual(rules_of(stmt_with(["predicate", "buildDefinition", "buildType"], "https://builds.example.com/other")), ["build-type"])
        doc = stmt_with(build, {"repository": "https://git.example.com/demo/tool", "ref": "refs/heads/dev", "flag": True})
        self.assertEqual(rules_of(doc), ["external-parameter-value"])
        extra = stmt_with(build, {"repository": "https://git.example.com/demo/tool", "ref": "refs/tags/v1", "flag": True, "more": 1})
        self.assertEqual(rules_of(extra), ["unexpected-external-parameter"])
        self.assertEqual(rules_of(stmt_with(build, {"repository": "https://git.example.com/demo/tool", "ref": "refs/tags/v1"})), ["missing-external-parameter"])
        for value in (1, "true", None, [True]):
            with self.subTest(value=value):
                same = stmt_with(build, {"repository": "https://git.example.com/demo/tool", "ref": "refs/heads/main", "flag": value})
                self.assertEqual(rules_of(same), ["external-parameter-value"])
        internal = stmt_with(["predicate", "buildDefinition", "internalParameters"], {"anything": "else"})
        self.assertEqual(rules_of(internal), [])
        both = rules_of(stmt_with(build, {"ref": "refs/heads/dev", "x": 1}))
        self.assertEqual(both, ["external-parameter-value", "unexpected-external-parameter", "missing-external-parameter", "missing-external-parameter"])

    def test_input_errors_exit_two(self) -> None:
        usage = "error: expected --statement FILE|- (--artifact FILE | --digest sha256:HEX) --policy FILE|-" + chr(10)
        pol, art, dig = sample("policy.json"), sample("artifact.txt"), "sha256:" + DIGEST
        good = sample("statement_clean.json")
        bad_args: List[List[str]] = [
            [], ["--bogus"], ["--statement", good], ["--statement", good, "--policy", pol], ["--statement", good, "--policy", pol, "--artifact", art, "--digest", dig],
            ["--statement", good, "--policy", pol, "--statement", good, "--digest", dig], ["--statement", "-", "--policy", "-", "--digest", dig],
            ["--statement", good, "--policy", pol, "--artifact", "-"], ["--statement", good, "--policy", pol, "--digest"], ["--statement", "", "--policy", pol, "--digest", dig],
            ["--statement", "--policy", pol, "--digest", dig],
        ]
        for args in bad_args:
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])
        base = ["--policy", pol, "--digest", dig]
        cases = [
            (["--statement", sample("missing.json")] + base, "error: --statement: cannot read the file"),
            (["--statement", ROOT] + base, "error: --statement: cannot read the file"),
            (["--statement", good, "--policy", pol, "--artifact", sample("missing.txt")], "error: --artifact: cannot read the file"),
            (["--statement", good, "--policy", pol, "--digest", "md5:" + DIGEST], "error: --digest: expected sha256: followed by 64 hex digits"),
            (["--statement", good, "--policy", pol, "--digest", "sha256:abc"], "error: --digest: expected sha256: followed by 64 hex digits"),
            (["--statement", good, "--policy", sample("policy_bad.json"), "--digest", dig], "error: --policy: missing policy key minLevel"),
        ]
        for args, want in cases:
            with self.subTest(want=want):
                self.assertEqual(run(args), [2, "", want + chr(10)])
        stdin_cases = [
            ("", "empty"), ("{", "not valid JSON"), ("[]", "not a JSON object"), ("x" * 1000001, "over 1,000,000 bytes"),
            ('{"a": 1, "a": 2}', "repeated key"), ('{"a": NaN}', "NaN or Infinity is not allowed"), ("[" * 100000, "nested too deeply"),
            (json.dumps(envelope(GOOD, payload="!!!")), "payload is not valid base64"),
            (json.dumps(envelope(GOOD, payload=5)), "payload is missing or not text"),
            (json.dumps({"payloadType": "application/vnd.in-toto+json", "signatures": []}), "payload is missing or not text"),
            (json.dumps(envelope(GOOD, payload=base64.b64encode(b"[1]").decode("ascii"))), "payload: not a JSON object"),
            (json.dumps(envelope(GOOD, payload=base64.b64encode(b"nope").decode("ascii"))), "payload: not valid JSON"),
        ]
        for text, reason in stdin_cases:
            with self.subTest(reason=reason):
                self.assertEqual(run(["--statement", "-"] + base, text), [2, "", "error: --statement: %s%s" % (reason, chr(10))])
        self.assertEqual(run(["--statement", "-"] + base, b"caf" + bytes([233]))[2], "error: --statement: not UTF-8" + chr(10))
        self.assertEqual(input_error(parse_policy, enc([])), "not a JSON object")
        for changes, reason in [({"extra": 1}, "unknown policy key"), ({"minLevel": 4}, "minLevel is not 1, 2 or 3"), ({"minLevel": True}, "minLevel is not 1, 2 or 3"),
                                ({"buildType": ""}, "buildType is empty or not text"), ({"trustedBuilders": {}}, "trustedBuilders is not a list"),
                                ({"trustedBuilders": [{"id": "a"}]}, "a trusted builder needs exactly id and level"),
                                ({"trustedBuilders": [{"id": "", "level": 1}]}, "a builder id is empty or not text"),
                                ({"trustedBuilders": [{"id": "a", "level": 0}]}, "a builder level is not 1, 2 or 3"),
                                ({"trustedBuilders": [{"id": "a", "level": 1}, {"id": "a", "level": 2}]}, "a builder id is listed twice"),
                                ({"externalParameters": []}, "externalParameters is not an object"),
                                ({"externalParameters": {"a": "b"}}, "an allowed-value list is not a list")]:
            with self.subTest(reason=reason):
                doc = copy.deepcopy(POLICY)
                doc.update(changes)
                self.assertEqual(input_error(parse_policy, enc(doc)), reason)
        self.assertEqual(input_error(parse_digest, "sha256:" + "g" * 64), "expected sha256: followed by 64 hex digits")

    def test_json_depth_ignores_brackets_inside_strings(self) -> None:
        raw = '{"note":"' + ("[" * 5000) + '"}'
        self.assertEqual(decode_json(raw.encode("utf-8")), {"note": "[" * 5000})
        self.assertEqual(decode_json(b'{"a":"say \\"[\\""}'), {"a": 'say "["'})
        parsed = decode_json(("[" * 960 + "]" * 960).encode("ascii"))
        self.assertEqual(_list_depth(parsed), 960)
        obj = decode_json(('{"k":' * 960 + "1" + "}" * 960).encode("ascii"))
        self.assertIsInstance(obj, dict)
        self.assertEqual(input_error(decode_json, ("[" * 961).encode("ascii")), "nested too deeply")
        self.assertEqual(input_error(decode_json, ("{" * 961).encode("ascii")), "nested too deeply")
        base = ["--policy", sample("policy.json"), "--digest", "sha256:" + DIGEST]
        code, _out, err = run(["--statement", "-"] + base, "[" * 960 + "]" * 960)
        self.assertEqual((code, err), (2, "error: --statement: not a JSON object" + chr(10)))
        code, _out, err = run(["--statement", "-"] + base, "[" * 961)
        self.assertEqual((code, err), (2, "error: --statement: nested too deeply" + chr(10)))

    def test_decode_json_leaves_the_recursion_limit_alone(self) -> None:
        before = sys.getrecursionlimit()
        errors: List[BaseException] = []
        lock = threading.Lock()

        def work() -> None:
            try:
                decode_json(b'{"a":1}')
                decode_json(("[" * 40 + "]" * 40).encode("ascii"))
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(sys.getrecursionlimit(), before)

    def test_samples_and_exact_output(self) -> None:
        note = "note: structure and policy only; no signature, certificate chain or transparency log was verified." + chr(10)
        pol, art = sample("policy.json"), sample("artifact.txt")
        for name in ("statement_clean.json", "envelope_clean.json"):
            self.assertEqual(run(["--statement", sample(name), "--artifact", art, "--policy", pol]), [0, "builder_level=3" + chr(10) + note, ""])
        code, out, err = run(["--statement", sample("statement_bad.json"), "--artifact", art, "--policy", pol])
        want = [
            "predicate-type: predicateType must be https://slsa.dev/provenance/v1, found https://slsa.dev/provenance/v0.2",
            "subject-no-digest: subject[1] has no digest object",
            "subject-missing: no subject lists sha256 " + DIGEST,
            "bad-timestamp: predicate.runDetails.metadata.startedOn must look like YYYY-MM-DDThh:mm:ssZ",
            "shared-parameter-name: ref is in externalParameters and internalParameters",
            "level-too-low: builder level 1 is below minLevel 2",
            "external-parameter-value: repository has a value the policy does not allow",
            "unexpected-external-parameter: extra is not in the policy",
            "builder_level=1",
        ]
        self.assertEqual((code, err, out), (1, "", chr(10).join(want) + chr(10) + note))
        with open(art, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), DIGEST)

    def test_output_is_ascii_and_cut(self) -> None:
        self.assertEqual(show("caf" + chr(233)), "caf?")
        self.assertEqual(show("x" * 61), "x" * 60 + "...")
        self.assertEqual(show(5), "(not text)")
        doc = stmt_with(["predicateType"], "t" + chr(233) + "x" * 100)
        findings, _ = evaluate(enc(doc), DIGEST, policy_of())
        self.assertTrue(all(ord(c) < 128 for line in findings for c in line))
        self.assertIn("found t?" + "x" * 58 + "...", findings[0])
        code, out, _ = run(["--statement", "-", "--digest", "sha256:" + DIGEST, "--policy", sample("policy.json")], json.dumps(doc))
        self.assertEqual(code, 1)
        self.assertTrue(all(ord(c) < 128 for c in out))


def _list_depth(value: object) -> int:
    depth = 0
    while isinstance(value, list):
        depth += 1
        if not value:
            return depth
        value = value[0]
    return depth
