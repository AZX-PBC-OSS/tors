#!/usr/bin/env bash
# Shared Cargo feature-graph and lean-graph boundary checks: `make lint` and
# ci.yml's lint job both invoke this script so the local and CI gates cannot
# drift. Usage: check_cargo_graphs.sh [features|lean] (default: both).
set -euo pipefail

check_features() {
  # Every per-surface feature compiles standalone and stays inside its
  # dependency cluster: `fold` builds the complete folding API on
  # unicode-normalization alone (the held UCD 17.0.0 pin), the regex-free
  # surfaces exclude the JSON/regex/Python clusters, `phonetic` excludes the
  # JSON/Python/document clusters while pulling `rphonetic`'s transitive
  # `regex`, and representative positive crates prove each tree was resolved
  # for the named feature.
  for f in encoding search regex phonetic random hashing json diff fuzzy grounding normalize chunk chunk-quality retrieval; do
    cargo check --locked --no-default-features --features "$f" > /dev/null
  done
  tree_of() { cargo tree --locked --no-default-features --features "$1" -e normal --prefix none; }
  fold_tree=$(tree_of fold)
  if printf "%s\n" "$fold_tree" | grep -Eq "^(memchr|anstyle-parse|sha2|const-hex|aho-corasick|pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "; then
    echo "the standalone fold graph contains a forbidden crate" >&2
    exit 1
  fi
  if ! printf "%s\n" "$fold_tree" | grep -Eq "^unicode-normalization v0\.1\.25$"; then
    echo "the standalone fold graph lost its held UCD 17.0.0 unicode-normalization pin" >&2
    exit 1
  fi
  for f in encoding search random hashing diff fuzzy grounding normalize chunk chunk-quality retrieval; do
    feature_tree=$(tree_of "$f")
    if printf "%s\n" "$feature_tree" | grep -Eq "^(jsonschema|serde_json|jiff|ryu-js|regex|fancy-regex|pyo3|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|legible|flate2|cfb|crc32fast|unicode-properties|quick-xml|data-url|imagesize) "; then
      echo "feature $f pulls an unrelated dependency cluster" >&2
      exit 1
    fi
  done
  phonetic_tree=$(tree_of phonetic)
  if printf "%s\n" "$phonetic_tree" | grep -Eq "^(jsonschema|serde_json|jiff|ryu-js|fancy-regex|pyo3|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|legible|flate2|cfb|crc32fast|unicode-properties|quick-xml|data-url|imagesize) "; then
    echo "the phonetic graph pulls the JSON/Python/document clusters" >&2
    exit 1
  fi
  check_has() {
    if ! tree_of "$1" | grep -Eq "^$2 "; then
      echo "feature $1 is missing its expected dependency $2" >&2
      exit 1
    fi
  }
  check_has encoding encoding_rs
  check_has search aho-corasick
  check_has phonetic rphonetic
  check_has random rand
  check_has hashing rs_merkle
  check_has diff similar
  check_has grounding unicode-normalization
  check_has normalize unicode-normalization
  check_has chunk fastcdc
  check_has retrieval rust-stemmers
  check_has chunk-quality twox-hash
  json_tree=$(tree_of json)
  check_has json jsonschema
  check_has json regex
  if printf "%s\n" "$json_tree" | grep -Eq "^pyo3 "; then
    echo "the json graph pulls pyo3" >&2
    exit 1
  fi
  regex_tree=$(tree_of regex)
  check_has regex regex
  if printf "%s\n" "$regex_tree" | grep -Eq "^(jsonschema|pyo3) "; then
    echo "the regex graph pulls the JSON/Python cluster" >&2
    exit 1
  fi
}

check_lean() {
  # The shipped library graph of `redaction,utf16` must contain none of the
  # crates that bind a build to a host OS, a Python interpreter, a regex
  # engine, or the document engines; `-e normal` scopes this to the library
  # graph (dev-only edges excluded). `cargo tree` also covers tors-wasm's OWN
  # normal graph: the crate is not a workspace member, so the root graph
  # cannot see the edges the shipped WASM module is built from, and
  # `cargo deny` has no crate deny-list to name-check them. That graph ships
  # the folding feature, so `unicode-normalization` is EXPECTED there -- held
  # at UCD 17.0.0 (`=0.1.25`) -- while every host-, Python-, regex-, and
  # document-bound crate stays forbidden. `ryu-js` is on both lists (the
  # `json` feature's RFC 8785 number formatter), as are `cfb`/`crc32fast` (the
  # .msg container/CRC crates), `legible`/`url`/`data-url`/`imagesize` (the
  # documents HTML/data-URL/image helpers), and `flate2`: finding any of them
  # in either lean graph means a feature edge widened behind the gating that
  # keeps this surface WASM-safe and small. The file list below is exactly the
  # lean graph's modules, so it moves with lib.rs's gating, and the grep keeps
  # those modules off the wall clock (wasm has no ambient source for it).
  local tree wasm_tree rc
  local lean_files=(
    src/char_class_impl.rs
    src/pii_impl.rs
    src/secret_impl.rs
    src/scrub_impl.rs
    src/scrub_impl/anchors.rs
    src/scrub_impl/api_key.rs
    src/scrub_impl/auth_frames.rs
    src/scrub_impl/auth_lanes.rs
    src/scrub_impl/auth_legacy.rs
    src/scrub_impl/auth_params.rs
    src/scrub_impl/auth_strict.rs
    src/scrub_impl/auth_tail.rs
    src/scrub_impl/auth_unknown.rs
    src/scrub_impl/bearer.rs
    src/scrub_impl/chain.rs
    src/scrub_impl/conninfo.rs
    src/scrub_impl/cookie.rs
    src/scrub_impl/framing.rs
    src/scrub_impl/jwt.rs
    src/scrub_impl/lexical.rs
    src/scrub_impl/names.rs
    src/scrub_impl/oauth.rs
    src/scrub_impl/pg_detail.rs
    src/scrub_impl/presigned.rs
    src/scrub_impl/quote_frames.rs
    src/scrub_impl/rules.rs
    src/scrub_impl/scan_state.rs
    src/scrub_impl/serialized_headers.rs
    src/scrub_impl/spans.rs
    src/scrub_impl/strict_tail.rs
    src/scrub_impl/uri_userinfo.rs
    src/utf16_impl.rs
    src/redactor_impl.rs
    src/redactor_impl/compile.rs
    src/redactor_impl/engine.rs
    src/redactor_impl/folded.rs
    src/redactor_impl/folded_map.rs
    src/redactor_impl/pipeline.rs
    src/redactor_impl/report.rs
    src/redactor_impl/resolve.rs
    src/redactor_impl/round_state.rs
    src/redactor_impl/rules.rs
    src/redactor_impl/schema.rs
    src/redactor_impl/segments.rs
    src/redactor_impl/state.rs
    src/redactor_impl/validators.rs
    src/redactor_error.rs
    src/limit_impl.rs
    src/key_matcher_impl.rs
    src/fold_impl.rs
    src/fold_table.rs
    src/casefold_table.rs
    src/controls_impl.rs
    src/url_scan_impl.rs
  )
  tree=$(cargo tree --locked --no-default-features --features redaction,utf16 -e normal --prefix none)
  if printf "%s\n" "$tree" | grep -Eq "^(pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|unicode-normalization|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "; then
    echo "the lean redaction,utf16 library graph contains a forbidden crate" >&2
    exit 1
  fi
  wasm_tree=$(cargo tree --locked --manifest-path tors-wasm/Cargo.toml -e normal --prefix none)
  if printf "%s\n" "$wasm_tree" | grep -Eq "^(pyo3|rand|getrandom|jsonschema|fancy-regex|regex|jiff|legible|url|data-url|imagesize|pdf_oxide|anydoc|office_oxide|html-to-markdown-rs|html5ever|flate2|cfb|crc32fast|ryu-js) "; then
    echo "the tors-wasm normal graph contains a forbidden crate" >&2
    exit 1
  fi
  if ! printf "%s\n" "$wasm_tree" | grep -Eq "^unicode-normalization v0\.1\.25$"; then
    echo "the tors-wasm normal graph lost its held UCD 17.0.0 unicode-normalization pin" >&2
    exit 1
  fi
  local f
  for f in "${lean_files[@]}"; do
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then
      echo "lean module missing or unreadable: $f" >&2
      exit 1
    fi
  done
  rc=0
  grep -En '(Instant|SystemTime)' "${lean_files[@]}" || rc=$?
  case "$rc" in
    0)
      echo "the lean redaction,utf16 modules must not use the wall clock" >&2
      exit 1
      ;;
    1) ;;
    *)
      echo "wall-clock grep failed with status $rc" >&2
      exit "$rc"
      ;;
  esac
}

mode="${1:-all}"
case "$mode" in
  features) check_features ;;
  lean) check_lean ;;
  all)
    check_lean
    check_features
    ;;
  *)
    echo "usage: $0 [features|lean]" >&2
    exit 2
    ;;
esac
