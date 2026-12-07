# slsa-provenance-check

Check that an SLSA build provenance statement names the right artifact, builder, build type and parameters for your policy, before you trust it.

[![Checks](https://github.com/bde-labs/slsa-provenance-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/slsa-provenance-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/slsa-provenance-check slsa-provenance-check --statement provenance.json --artifact my-file --policy policy.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/slsa-provenance-check
slsa-provenance-check --statement provenance.json --artifact my-file --policy policy.json

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/slsa-provenance-check.git && cd slsa-provenance-check
python3 -B -m slsa_provenance_check --statement samples/statement_bad.json --artifact samples/artifact.txt --policy samples/policy.json
python3 -B -m slsa_provenance_check --statement samples/envelope_clean.json --artifact samples/artifact.txt --policy samples/policy.json
bash check
```

Output of `python3 -B -m slsa_provenance_check --statement samples/statement_bad.json --artifact samples/artifact.txt --policy samples/policy.json` (exit code 1):

```text
predicate-type: predicateType must be https://slsa.dev/provenance/v1, found https://slsa.dev/provenance/v0.2
subject-no-digest: subject[1] has no digest object
subject-missing: no subject lists sha256 628c0d276c756e91084c5e3052093fabee26183b5e8a03c38fb683e6a90177c6
bad-timestamp: predicate.runDetails.metadata.startedOn must look like YYYY-MM-DDThh:mm:ssZ
shared-parameter-name: ref is in externalParameters and internalParameters
level-too-low: builder level 1 is below minLevel 2
external-parameter-value: repository has a value the policy does not allow
unexpected-external-parameter: extra is not in the policy
builder_level=1
note: structure and policy only; no signature, certificate chain or transparency log was verified.
```

This tool reads a made-up SLSA v1.2 build provenance statement and a policy you wrote, and checks structure and policy only. It does not verify any signature, certificate chain or transparency log, so a pass does not mean an artifact is authentic.

SLSA (Supply-chain Levels for Software Artifacts) provenance is the statement a build system publishes to say how a file was built. All data in `samples/` is invented: `example.com` style hosts, no real package, repository, key or log entry. The rules follow the SLSA v1.2 pages "Verifying artifacts" and "Build provenance" (slsa.dev, Community Specification License 1.0; only short rule phrases are quoted) and the Sigstore client specification, section 4.5, for the DSSE envelope. No code was copied from slsa-verifier, cosign or any Sigstore client.

## Use

    python3 -B -m slsa_provenance_check --statement FILE|- (--artifact FILE | --digest sha256:HEX) --policy FILE|-
    bash check

Every option is given exactly once. `-` means standard input and may be used for only one of `--statement` and `--policy`. `--artifact` is a file whose SHA-256 the tool computes (it never writes anything); `--digest` gives the SHA-256 directly (hex in either case). Statement and policy files are UTF-8 JSON of at most 1,000,000 bytes.

The statement is either a bare in-toto Statement, or a DSSE envelope: an object with `payloadType`, `payload` (standard base64, with padding) and `signatures`. An object that has any of those three keys is treated as an envelope.

The policy is one JSON object with exactly these keys:

    {"trustedBuilders": [{"id": "...", "level": 1}], "buildType": "...", "externalParameters": {"name": ["allowed value"]}, "minLevel": 1}

`level` and `minLevel` are 1, 2 or 3. Allowed values are compared as exact JSON: a string is not a number, `true` is not 1, and a number is compared by value. No patterns.

## Output and exit codes

One line per finding, `RULE: DETAIL`, in the order below. Then `builder_level=N` when the statement names a builder, then a fixed note line saying nothing was verified. Exit 0 if there is no finding, 1 if there is at least one, 2 for a usage problem or an input that cannot be used (unreadable file, empty, over 1,000,000 bytes, not UTF-8, not JSON, repeated key, NaN, not an object, a payload that is not base64 or not a JSON object, a bad digest, a malformed policy): one stderr line `error: --statement: reason` (or `--artifact`, `--digest`, `--policy`) and nothing on stdout. Text taken from the files is shown as printable ASCII (anything else as `?`) and cut to 60 characters.

## Rules

- `payload-type`, `signature-count` (envelope only): `payloadType` must be `application/vnd.in-toto+json`; `signatures` must be a list with exactly one entry. Entries are only counted; nothing is checked inside them.
- `statement-type`, `predicate-type`: `_type` must be `https://in-toto.io/Statement/v1` and `predicateType` must be `https://slsa.dev/provenance/v1`, compared as written. The URIs are not resolved.
- `subject-empty`, `subject-no-digest`, `subject-missing`: `subject` must be a non-empty list; each entry needs a non-empty `digest` object; the artifact's SHA-256 must equal the `sha256` value of at least one entry (hex compared without regard to case). A digest under another algorithm key does not count.
- `missing-field`: `predicate.buildDefinition.buildType` and `predicate.runDetails.builder.id` must be non-empty text and `predicate.buildDefinition.externalParameters` must be an object. A missing field, null and an empty string are the same thing.
- `bad-timestamp`: `predicate.runDetails.metadata.startedOn` and `finishedOn`, when present, must look like `YYYY-MM-DDThh:mm:ssZ` and be a real date and time.
- `shared-parameter-name`: a name used in both `externalParameters` and `internalParameters` (the spec says it should not be).
- `level-too-low`: the builder level is the policy level for the exact `builder.id`, or 1 when the id is not listed; it must be at least `minLevel`.
- `build-type`: `buildType` must equal the policy's.
- `unexpected-external-parameter`, `external-parameter-value`, `missing-external-parameter`: every statement parameter must be a policy key with one of its allowed values, and every policy key must be present.

Unrecognized fields anywhere else are ignored with no finding, as the spec's parsing rule says. `internalParameters` (other than the shared-name rule) and `resolvedDependencies` are not compared: the spec says internal parameters need not be verified and dependency completeness is best effort up to level 3.

## Open facts and out of scope

Open: the Source Track and verification summary attestations of SLSA v1.2 are not modeled and were not read in full; whether common clients apply the same rule for unrecognized external parameters by default was not checked; the in-toto Statement specification was not read beyond what the SLSA and Sigstore pages quote; whether `startedOn` and `finishedOn` live under `runDetails.metadata` as this tool assumes was read from the SLSA v1.2 page. Out of scope: signature, certificate, timestamp and transparency-log verification, fetching bundles or artifacts, VSA files, dependency recursion.

## Contributing

Bug reports, new made-up statements and policies, and rule corrections that cite the SLSA or Sigstore specifications are welcome.
Open an issue at https://github.com/bde-labs/slsa-provenance-check/issues or start a thread at https://github.com/bde-labs/slsa-provenance-check/discussions.
Run `bash check` before you send a pull request; it must exit 0.
