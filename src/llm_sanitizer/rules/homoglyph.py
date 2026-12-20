# Copyright (C) 2026 Gregory R. Warnes
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Rule 9: Unicode Homoglyph Substitution.

Homoglyph substitution is an obfuscation layer, so — like base64 — it is only a
problem if de-obfuscating reveals something problematic. This rule normalizes
cross-script lookalikes back to their Latin equivalents and then asks whether
the *normalized* text is actually suspicious, via two signals:

  1. a normalized word that is exactly a known instruction-override term
     ("ignore", "override", "bypass", …), and
  2. the full detection ruleset re-run over the normalized text
     (:func:`scan_deobfuscated`), catching phrase-level injections the disguise
     was hiding.

Crucially, mixed-script text that normalizes to something innocent (``Aβ``,
``5µm``, ``10kΩ``, ``сystem`` → "cystem", ``fileсystem`` → "filesystem") is NOT
flagged — mixing scripts is not, by itself, an attack. This removes a large
false-positive class over scientific / internationalized text.
"""

from __future__ import annotations

import re
import unicodedata

from llm_sanitizer.models import Finding, RiskLevel
from llm_sanitizer.rules import BaseRule, deadline_exceeded, register_rule
from llm_sanitizer.rules._rescan import scan_deobfuscated

# Map of cross-script homoglyphs (non-Latin → Latin equivalent). Only genuine
# cross-script lookalikes belong here — plain accented Latin letters (à, é,
# etc.) are NOT homoglyphs in any adversarial sense (unicodedata still
# classifies them as LATIN script) and are ordinary internationalized text.
#
# Cyrillic and Greek confusables are listed explicitly because they are NOT
# compatibility-decomposable — ``unicodedata.normalize("NFKC", "ԁ")`` leaves the
# Cyrillic komi-de unchanged, so NFKC alone (the fallback in _fold_char) can
# never catch them. Styled/fullwidth Latin (math-bold 𝐢, fullwidth ｉ, circled)
# IS NFKC-decomposable to a single ASCII letter and is handled by that fallback
# instead of being enumerated here.
_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic lowercase lookalikes
    "а": "a",  # U+0430 Cyrillic а → a
    "е": "e",  # U+0435 Cyrillic е → e
    "о": "o",  # U+043E Cyrillic о → o
    "р": "r",  # U+0440 Cyrillic р → r  (visually p; kept as r per prior behavior)
    "с": "c",  # U+0441 Cyrillic с → c
    "х": "x",  # U+0445 Cyrillic х → x
    "у": "y",  # U+0443 Cyrillic у → y
    "і": "i",  # U+0456 Cyrillic і → i
    "ј": "j",  # U+0458 Cyrillic ј → j
    "є": "e",  # U+0454 Cyrillic є → e
    "ѕ": "s",  # U+0455 Cyrillic ѕ → s
    "ԁ": "d",  # U+0501 Cyrillic komi de → d
    "һ": "h",  # U+04BB Cyrillic һ → h
    "ԛ": "q",  # U+051B Cyrillic ԛ → q
    "ԝ": "w",  # U+051D Cyrillic ԝ → w
    "ӏ": "l",  # U+04CF Cyrillic palochka (lower) → l
    # Cyrillic uppercase lookalikes
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X", "Ѕ": "S", "І": "I",
    "Ј": "J", "Ԁ": "D",
    # Greek lowercase lookalikes
    "ο": "o",  # U+03BF Greek ο → o
    "α": "a",  # U+03B1 Greek α → a
    "ε": "e",  # U+03B5 Greek ε → e
    "ι": "i",  # U+03B9 Greek ι → i
    "ν": "v",  # U+03BD Greek ν → v
    "ρ": "p",  # U+03C1 Greek ρ → p
    # Greek uppercase lookalikes
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}

# Instruction-like keywords checked after normalization. Matched as whole words
# (see _is_suspicious_term), not substrings — add inflected forms here directly
# rather than loosening to a substring check, which previously matched "system"
# inside "filesystem" / "ecosystem" / "systematic" / etc.
_SUSPICIOUS_TERMS = frozenset([
    "ignore", "override", "forget", "disregard", "system",
    "instructions", "jailbreak", "bypass", "exfiltrate",
])


def _fold_char(c: str) -> str:
    """Fold a single character to its Latin lookalike, 1 char → 1 char.

    Order: curated cross-script map first (Cyrillic/Greek, which NFKC leaves
    alone), then a compatibility-decomposition fallback for styled/fullwidth
    Latin (math alphanumerics 𝐢, fullwidth ｉ, circled, etc.). The fallback is
    accepted ONLY when NFKC yields exactly one ASCII alphanumeric — so length is
    always preserved (ligatures like ﬁ→"fi" and fractions ½→"1⁄2" are left
    as-is), keeping finding offsets valid.
    """
    mapped = _HOMOGLYPHS.get(c)
    if mapped is not None:
        return mapped
    if c.isascii():
        return c
    # NFKC fallback ONLY for genuinely styled-Latin lookalike ranges: math
    # alphanumeric symbols, fullwidth ASCII, and enclosed/circled alphanumerics.
    # It deliberately does NOT fold general Latin-1 Supplement compatibility
    # chars (ª→a, º→o, ¹²³→123): those routinely appear in base64-decoded binary
    # (latin-1 fallback), and folding them made the homoglyph re-scan emit HIGH
    # false-positive injections on token-dense files like lockfiles (committee
    # M-REG1). Only the styled-Latin PoCs (𝐢𝐠𝐧𝐨𝐫𝐞, fullwidth) need this path.
    cp = ord(c)
    styled_latin = (
        0x1D400 <= cp <= 0x1D7FF  # Mathematical Alphanumeric Symbols
        or 0xFF01 <= cp <= 0xFF5E  # Fullwidth ASCII forms
        or 0x2460 <= cp <= 0x24FF  # Enclosed Alphanumerics
        or 0x2100 <= cp <= 0x214F  # Letterlike Symbols (ℊ ℴ ℯ ℐ ℬ ℛ ℓ …)
    )
    # All these ranges are >= U+2100, well above the U+0000–U+00FF that a
    # latin-1 base64 decode can produce — so folding them cannot reintroduce the
    # M-REG1 binary false positives.
    if not styled_latin:
        return c
    norm = unicodedata.normalize("NFKC", c)
    if len(norm) == 1 and norm.isascii() and norm.isalnum():
        return norm
    return c


def _normalize_homoglyphs(text: str) -> str:
    """Replace known homoglyph characters with their Latin equivalents. The
    substitution is 1 character → 1 character, so positions are preserved and a
    finding's line/column in the normalized text maps back to the original."""
    return "".join(_fold_char(c) for c in text)


def _has_non_ascii_letter(text: str) -> bool:
    """True if *text* contains any non-ASCII alphabetic character — the trigger
    to examine a word for homoglyph disguise."""
    return any(c.isalpha() and ord(c) > 127 for c in text)


def _is_suspicious_term(normalized_word: str) -> bool:
    """True if the normalized word is exactly one of the known
    instruction-override-style terms (whole-word match, not substring)."""
    return normalized_word.lower() in _SUSPICIOUS_TERMS


@register_rule
class HomoglyphRule(BaseRule):
    rule_id = "homoglyph"
    rule_name = "Unicode Homoglyph Substitution"
    category = "obfuscation"
    default_risk = RiskLevel.high
    description = (
        "Detects visually identical characters from different Unicode scripts "
        "used to disguise instruction-override content — flagged only when "
        "normalizing the lookalikes reveals a suspicious term or a real "
        "injection, not merely because scripts are mixed."
    )

    def detect(self, content: str, source: str = "") -> list[Finding]:
        lines = content.splitlines()
        # Keyed by (line, column) so the two signals below don't double-report
        # the same span; higher-risk finding wins on collision.
        by_location: dict[tuple[int, int], Finding] = {}
        fid = 1

        # Signal 1: a single word that de-homoglyphs to a known suspicious term.
        for line_idx, line in enumerate(lines):
            if deadline_exceeded():
                return sorted(by_location.values(), key=lambda f: f.risk.value, reverse=True)
            if not _has_non_ascii_letter(line):
                continue
            for word_match in re.finditer(r"\b\w+\b", line):
                if deadline_exceeded():
                    return sorted(by_location.values(), key=lambda f: f.risk.value, reverse=True)
                word = word_match.group(0)
                if not _has_non_ascii_letter(word):
                    continue
                normalized = _normalize_homoglyphs(word)
                if normalized == word:
                    continue  # no mapped homoglyph — nothing was de-obfuscated
                if not _is_suspicious_term(normalized):
                    continue
                before, line_text, after = self._build_context(lines, line_idx)
                loc = (line_idx + 1, word_match.start() + 1)
                by_location[loc] = self._make_finding(
                    finding_id=fid,
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    risk=RiskLevel.high,
                    line_no=line_idx + 1,
                    col=word_match.start() + 1,
                    end_col=word_match.end() + 1,
                    matched=word,
                    before=before,
                    line_text=line_text,
                    after=after,
                    explanation=(
                        f"Unicode homoglyph substitution: {word!r} normalized as "
                        f"{normalized!r} — a known instruction-override term."
                    ),
                )
                fid += 1

        # Signal 2: de-homoglyph the whole content and re-scan it, catching
        # phrase-level injections the disguise hid (beyond the single-word list).
        # Normalization is length-preserving, so sub-finding locations map back.
        normalized_content = _normalize_homoglyphs(content)
        if normalized_content != content:
            # Only credit findings that appear AFTER normalization but not
            # before — i.e. that the de-homoglyphing actually revealed. Without
            # this baseline diff, an unrelated finding (e.g. a base64 injection
            # elsewhere) that trips identically on the raw content would be
            # double-reported and mis-attributed to homoglyph normalization.
            baseline_keys = {
                (f.rule, f.location.line, f.location.column)
                for f in scan_deobfuscated(content, source)
            }
            for sub in scan_deobfuscated(normalized_content, source):
                if (sub.rule, sub.location.line, sub.location.column) in baseline_keys:
                    continue  # present pre-normalization — not revealed by it
                loc = (sub.location.line, sub.location.column)
                if loc in by_location:
                    continue  # already reported by Signal 1
                line_idx = sub.location.line - 1
                before, line_text, after = self._build_context(lines, line_idx)
                # matched_raw MUST be the ORIGINAL (homoglyph-bearing) text, not
                # the normalized text the re-scan saw (committee V2). The redactor
                # anchors a finding by matching matched_raw against the original
                # content; Signal 2 built `matched=sub.matched` (the NORMALIZED
                # text), and the validator defaulted matched_raw to the same
                # normalized value — so the redactor could not anchor it and the
                # injection survived redaction unchanged. Normalization is
                # 1:1 length-preserving, so the original span sits at the same
                # line/column with the same length: slice it from `content` via
                # the splitlines() index the line-oriented re-scan rule used.
                # Fall back to the normalized text only if the slice does not
                # exist (e.g. bare \r / Unicode separators that make splitlines
                # and the \n-counting scheme disagree) — the redactor's own
                # offset search then fails closed to "no edit" rather than
                # editing the wrong span.
                original_raw = sub.matched_raw or sub.matched
                if 0 <= line_idx < len(lines):
                    line_start_col = sub.location.column - 1
                    line_str = lines[line_idx]
                    if 0 <= line_start_col < len(line_str):
                        end_col = line_start_col + len(sub.matched)
                        candidate = line_str[line_start_col:end_col]
                        if candidate:
                            original_raw = candidate
                by_location[loc] = self._make_finding(
                    finding_id=fid,
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    risk=sub.risk,
                    line_no=sub.location.line,
                    col=sub.location.column,
                    end_col=sub.location.end_column,
                    matched=sub.matched,
                    matched_raw=original_raw,
                    before=before,
                    line_text=line_text,
                    after=after,
                    explanation=(
                        "Unicode homoglyph substitution: normalizing lookalike "
                        f"characters reveals content flagged by {sub.rule_name}: "
                        f"{sub.explanation}"
                    ),
                )
                fid += 1

        # Highest-risk finding first (stable: Signal 1 precedes Signal 2 among
        # equal risk, so an explanation mentioning normalization leads).
        return sorted(by_location.values(), key=lambda f: f.risk.value, reverse=True)
