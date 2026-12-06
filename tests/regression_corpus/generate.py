"""Deterministic generator for the regression corpus payloads in this
directory. Run from the repo root: ``uv run --no-sync python
tests/regression_corpus/generate.py``. The output is committed and the
runner (tests/test_regression_corpus.py) reads the committed files — the
tests never regenerate anything; this script is provenance only and
idempotent (re-running reproduces byte-identical files).

Each payload is the minimal repro shape for one manifest entry
(manifest.toml maps payload -> surface -> invariant -> status). Full-shape
vendor tokens are spelled with the manifest's `%%` splice marker right
after the prefix head (the runner removes it before the scrub) so committed
bytes never carry contiguous tokens.
"""

from __future__ import annotations

import json
from pathlib import Path

out = Path(__file__).parent

# minhash-wide-shingle-budget: 20k-token stream paired with shingle_size=10000
# (over budget) and 1000 (under ceiling).
(out / "minhash-shingle-flood.txt").write_text(
    " ".join(f"w{i}" for i in range(20_000)), encoding="utf-8"
)

# scrub-pii-pem-header-flood: all-different header words, no verifying END.
n = 1000
(out / "scrub-pii-pem-flood.txt").write_text(
    "".join(f"-----BEGIN K{i} PRIVATE KEY-----\n" for i in range(n))
    + "".join(f"-----END L{i} PRIVATE KEY-----\n" for i in range(n)),
    encoding="utf-8",
)

# scrub-pii-vendor-credentials: vendor tokens (with `%%` splice marker so
# committed blobs never carry contiguous tokens) plus a PGP private key block.
gho = "gho_" + "%%" + "16C7y42VZ6TyZwTEZwZ0Czfs6k5F9wJZ0RZ8x"
ghu = "ghu_" + "%%" + "16C7y42VZ6TyZwTEZwZ0Czfs6k5F9wJZ0RZ8x"
ghs = "ghs_" + "%%" + "16C7e42F292c6912E7710c838347Ae178B4a1"
ghr = "ghr_" + "%%" + "16C7y42VZ6TyZwTEZwZ0Czfs6k5F9wJZ0RZ8x"
glpat = "glpat-" + "%%" + "abcdefghij0123456789"
(out / "scrub-pii-credentials.txt").write_text(
    f"auth failed for {gho}\n"
    f"auth failed for {ghu}\n"
    f"auth failed for {ghs}\n"
    f"auth failed for {ghr}\n"
    f"auth failed for {glpat}\n"
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQdGBGX...\n-----END PGP PRIVATE KEY BLOCK-----\n",
    encoding="utf-8",
)

# scrub-pii-escape-glued-keys: keys glued after \n, \uXXXX, and %XX escapes.
(out / "scrub-pii-escaped-newline.txt").write_text(
    "err:\\nsk-proj-abcdefghijklmnopqrstuvwx", encoding="utf-8"
)
(out / "scrub-pii-uXXXX-escape.txt").write_text(
    "invalid key \\u0027sk-proj-abcdefghijklmnopqrstuvwx", encoding="utf-8"
)
(out / "scrub-pii-pctXX-escape.txt").write_text(
    "url?key%3DAIza" + "%%" + "a" * 35, encoding="utf-8"
)

# replace-many-masked-dense-matches: 400k matches against a 400k-char value.
(out / "replace-many-masked-dense.txt").write_text("a" * 400_000, encoding="utf-8")

# chunk-text-overlap-whitespace-run: 300k newline run.
(out / "chunk-text-whitespace-run.txt").write_text("\n" * 300_000, encoding="utf-8")

# chunk-hierarchical-separator-cut: separator-as-chunk on realized-cut path.
(out / "chunk-hierarchical-separator-cut.txt").write_text("a\n\n\n\nb", encoding="utf-8")

# utf8-byte-len-fresh-string-gil-fairness: 64 KiB non-ASCII string.
(out / "utf8-byte-len-fresh-nonascii.txt").write_text(
    ("éü中īñ" * 13_107)[:65_536], encoding="utf-8"
)

# scrub-pii-glued-pem-blocks: PEM key glued to preceding block's END marker.
(out / "scrub-pii-glued-pem.txt").write_text(
    "-----END CERTIFICATE----------BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
    encoding="utf-8",
)

# documents-html-backtick-runs: 800 backtick runs of increasing length.
runs = 800
(out / "documents-html-backticks.html").write_text(
    "<html><body><p>" + "".join(("`" * k + "x") for k in range(1, runs)) + "</p></body></html>",
    encoding="utf-8",
)

# sequence-lying-len-catchable: trivial text; lying Sequence is constructed by runner.
(out / "sequence-lying-len.txt").write_text("x", encoding="utf-8")

# repair-json-shared-ref-schema-dag: document for shared-ref schema walk.
(out / "repair-json-shared-ref-schema.txt").write_text("{}", encoding="utf-8")

# replace-many-output-amplification: 1000 matches against a 125KB value.
(out / "replace-many-amplification.txt").write_text("a" * 1000, encoding="utf-8")

# repair-json-enum-deadline-bound: 1500-char enum-miss document.
(out / "repair-json-enum-deadline.txt").write_text("b" * 1500, encoding="utf-8")

# scrub-pii-hex-octal-escape-glued-keys: \xHH and \NNN glued to valid keys.
(out / "scrub-pii-hex-octal-glued.txt").write_text(
    "prefix\\x1bsk-abcdefghijklmnopqrstuvwx\n"
    "prefix\\163k-abcdefghijklmnopqrstuvwx\n",
    encoding="utf-8",
)

# chunk-hierarchical-separator-remainder: separator-only chunk via remainder path.
(out / "chunk-hierarchical-separator-remainder.txt").write_text("aaaa", encoding="utf-8")

# repair-json-wide-schema-properties: 2500-key document matching a 2500-property schema.
(out / "repair-json-wide-schema.txt").write_text(
    json.dumps({f"k{i}": f"v{i}" for i in range(2500)}), encoding="utf-8"
)

for p in sorted(out.iterdir()):
    if p.is_file() and p.suffix != ".py" and p.name != "manifest.toml":
        print(f"{p.name}: {p.stat().st_size} bytes")
