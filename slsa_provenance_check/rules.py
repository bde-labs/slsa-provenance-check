from typing import Tuple

MAX_BYTES: int = 1000000
MAX_SHOWN: int = 60
PAYLOAD_TYPE: str = "application/vnd.in-toto+json"
STATEMENT_TYPE: str = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE: str = "https://slsa.dev/provenance/v1"
OPTIONS: Tuple[str, ...] = ("--statement", "--artifact", "--digest", "--policy")
POLICY_KEYS: Tuple[str, ...] = ("trustedBuilders", "buildType", "externalParameters", "minLevel")
NOTE: str = "note: structure and policy only; no signature, certificate chain or transparency log was verified."
USAGE: str = "error: expected --statement FILE|- (--artifact FILE | --digest sha256:HEX) --policy FILE|-"
