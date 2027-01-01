"""Adversarial flooding: every near-miss survives as identity and the
bounded-match lanes are masked without leaking a near-miss into the
output. A quadratic scan over these shapes would surface as a hung run
rather than a failed assertion; wall-clock measurement lives in
``benches/redactor.rs``.
"""

from __future__ import annotations

import tors
from redactor_support import warden_redactor

# --- adversarial shape -----------------------------------------------------


def test_adversarial_floods_preserve_near_misses_and_mask_matches() -> None:
    """Adversarial floods preserve every near-miss and mask the two
    bounded-match lanes without leaking a near-miss into the output.

    A quadratic scan over these shapes would need ~10^10 operations
    (seconds to minutes), so a superlinear regression surfaces as a hung
    run rather than a failed assertion; wall-clock measurement lives in
    ``benches/redactor.rs``.
    """
    redactor = warden_redactor()
    flood = (
        ("pat" * 40_000)
        + ("=" * 40_000)
        + ("::" * 20_000)
        + ("mrn " + "." * 32) * 2_000
        + ("a//b" * 20_000)
    )
    assert redactor.scrub(flood) == flood  # every near-miss is a non-match

    # The same discipline for a segment rule whose interior run is
    # unbounded: every `a` start reaches the same long run, so a
    # per-start re-walk would be quadratic.
    field = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "field",
                [tors.Seg.literal("a"), tors.Seg.run("token", min=1), tors.Seg.literal("x")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )
    segment_flood = "a" * 200_000 + "b" * 200_000
    assert field.scrub(segment_flood) == segment_flood

    # The rejection-resume lane: a segment match its validator refuses
    # resumes one scalar in (so it cannot hide an overlapping match), which
    # must stay one bounded attempt per position — a per-start re-walk of
    # the run would be quadratic.
    card = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [tors.Seg.run("digits", min=1), tors.Seg.literal("x")],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
            )
        ]
    )
    rejected = "1" * 200_000 + "x"
    assert card.scrub(rejected) == rejected
    folded_rejected = "1" * 200_000 + "ｘ"
    assert card.scrub_folded(folded_rejected) == folded_rejected

    # A repeated-prefix flood: every `pat` shares one long tail, so a
    # per-candidate tail walk would be quadratic.
    pats = tors.CompiledRedactor(
        [tors.Rule.prefix("pat", ["pat"], min_tail=2, tail_charset="token")]
    )
    assert pats.scrub("pat" * 25_000).startswith("***")

    # A repeated-KV-delimiter flood whose values open an unterminated
    # quote: the nested candidates union into one mask ending at the final
    # quote, so only the tail after it survives (the same at 20,000 units).
    kv_rule = tors.CompiledRedactor([tors.Rule.kv("kv", ["password"])])
    assert kv_rule.scrub("password='x " * 2_000) == "***x "

    # The anchored `kv` token walk reaches the enclosing key token once per
    # matched delimiter, so a repeated long compound prefix stays linear
    # while anchored matches resolve and near-miss framings stay untouched.
    anchored_seg = tors.CompiledRedactor(
        [tors.Rule.kv("kv", ["key"], key_match="segment", anchors=["query"])]
    )
    compound = "a" * 200 + "_key=1"
    assert anchored_seg.scrub(("?" + compound + " ") * 2_000).count("***") == 2_000
    near_miss = (" " + compound) * 2_000
    assert anchored_seg.scrub(near_miss) == near_miss

    # The rejection-resume lane in the `kv` arm: a value its validator
    # refuses is not spent, so every delimiter inside it is examined and
    # asks for the end of the run it starts in. The run memo answers those
    # in O(1); a per-delimiter re-walk of the same run is quadratic (a 4x
    # input would cost 16x time instead of 4x).
    card_kv = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "card",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted"],
                validator="luhn",
            )
        ]
    )
    kv_rejected_large = "password=x:" * 80_000
    assert card_kv.scrub(kv_rejected_large) == kv_rejected_large
    assert card_kv.scrub_folded(kv_rejected_large) == kv_rejected_large


