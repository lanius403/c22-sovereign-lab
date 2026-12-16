"""Strictly local, anti-boilerplate public-consultation drafting helper.

Pure Python 3.9+ standard library only. Enforces `AUTOMATED_SUBMISSIONS_ALLOWED == False`:
zero HTTP clients, zero form scraping, zero automated submissions, and hard originality
checks so every submission is authentically authored and manually submitted by a real
individual under their own name.
"""

from __future__ import annotations

import re
from typing import Any, Sequence

from sovereign_lab import contracts

GAZETTE_PART_1_URL: str = "https://gazette.gc.ca/consult/consult2-eng.html"
PARLIAMENT_MP_FINDER_URL: str = "https://www.ourcommons.ca/members/en"

STATUTORY_FACTOR_LABELS: dict[str, str] = {
    "technical_feasibility": "Technical Feasibility",
    "compliance_cost": "Compliance Cost",
    "cybersecurity_impact": "Cybersecurity Impact",
    "privacy_impact": "Privacy Impact",
}

# Non-submittable factual study outlines covering each of the 4 statutory GiC factors.
# Copying these verbatim triggers BOILERPLATE_DETECTED (> COMMENT_MAX_BOILERPLATE_SIMILARITY).
BUILT_IN_REFERENCE_TEMPLATES: dict[str, str] = {
    "technical_feasibility": (
        "Reference study outline (do not submit verbatim): When evaluating technical "
        "feasibility under proposed Part 2 SAAIA regulations, Governor in Council rules "
        "should distinguish transport-layer network metadata from end-to-end encrypted "
        "user payloads where service providers do not hold decryption keys. Requiring "
        "zero-knowledge platforms to introduce plaintext mediation gateways or key escrow "
        "fundamentally alters cryptographic protocol invariants, introduces synchronization "
        "and state-drift risks across distributed releases, and cannot selectively grant "
        "access solely to authorized domestic actors without weakening security guarantees "
        "for all legitimate subscribers."
    ),
    "compliance_cost": (
        "Reference study outline (do not submit verbatim): When assessing compliance cost "
        "under Bill C-22 regulatory impact analysis, small and medium Canadian operators, "
        "rural networks, and independent software teams face disproportionate engineering, "
        "auditing, and continuous security-maintenance expenses from bespoke intercept "
        "interfaces and 180-day metadata retention stores. Upfront capital costs are only "
        "one component; ongoing vulnerability patching, hardened access auditing, breach "
        "liability exposure, and post-quantum cryptographic migration costs must be "
        "quantified transparently before imposing uniform technical mandates across "
        "diverse electronic service providers."
    ),
    "cybersecurity_impact": (
        "Reference study outline (do not submit verbatim): When evaluating cybersecurity "
        "impact, regulators should account for documented compromises of centralized "
        "lawful-intercept infrastructure such as the Salt Typhoon telecommunications "
        "intrusions highlighted by CISA and the FBI, alongside the December 2, 2026 "
        "multi-agency post-quantum migration warnings and Canadian Centre for Cyber "
        "Security ITSM.40.001 guidance. Concentrating subscriber communications or long-lived "
        "metadata in centrally accessible gateways creates high-value targets with systemic "
        "blast radius, unlogged privileged-read exposure, and persistent residual "
        "exfiltration risk even after formal warrant expiry."
    ),
    "privacy_impact": (
        "Reference study outline (do not submit verbatim): When weighing privacy impact, "
        "mandatory retention of subscriber metadata for extended periods such as 180 days "
        "enables fine-grained reconstruction of personal associations, commercial "
        "operations, journalistic sources, medical contacts, and political activity even "
        "without message plaintext. Regulations should clearly define strict minimization, "
        "cryptographic access logging, independent oversight, narrow proportionality limits, "
        "and explicit statutory safeguards preventing secondary use, bulk aggregation, or "
        "degradation of strong end-to-end encryption relied upon by Canadian citizens and "
        "businesses."
    ),
}

_PLACEHOLDER_AUTHOR_EXACT: frozenset[str] = frozenset(
    {
        "bot",
        "anon",
        "anonymous",
        "test",
        "tester",
        "testing",
        "user",
        "user123",
        "admin",
        "administrator",
        "guest",
        "nobody",
        "placeholder",
        "unknown",
        "n/a",
        "na",
        "none",
        "null",
        "fake",
        "spam",
        "citizen",
        "canadian",
        "john doe",
        "jane doe",
        "foo",
        "bar",
        "foo bar",
        "asdf",
        "qwerty",
        "example",
        "sample",
        "submitter",
        "author",
        "name",
    }
)

_PLACEHOLDER_AUTHOR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:user|bot|anon|anonymous|test|tester|account|submitter|citizen|guest)[-_ ]?\d+$", re.IGNORECASE),
    re.compile(r"^(?:auto[-_ ]?)?bot(?:[-_ ]?(?:account|user|script|submitter|\d+))?$", re.IGNORECASE),
    re.compile(r"(?:^|\b)anon(?:ymous)?(?:\b|$)", re.IGNORECASE),
    re.compile(r"^test(?:er|ing|[-_ ]?\d*)?$", re.IGNORECASE),
)

_PLACEHOLDER_ROLE_EXACT: frozenset[str] = frozenset(
    {
        "bot",
        "anon",
        "anonymous",
        "test",
        "tester",
        "user",
        "user123",
        "none",
        "n/a",
        "na",
        "null",
        "placeholder",
        "unknown",
        "asdf",
        "qwerty",
    }
)

_WORD_RE = re.compile(r"[^\W_]+(?:'[^\W_]+)?", re.UNICODE)

_FACTOR_HINTS: dict[str, re.Pattern[str]] = {
    "technical_feasibility": re.compile(
        r"\b(?:technical\s+feasibility|feasible|protocol|architecture|end-to-end|e2ee|key\s+escrow|decrypt)\b",
        re.IGNORECASE,
    ),
    "compliance_cost": re.compile(
        r"\b(?:compliance\s+cost|cost|expense|budget|small\s+business|sme|burden|engineering\s+cost)\b",
        re.IGNORECASE,
    ),
    "cybersecurity_impact": re.compile(
        r"\b(?:cybersecurity|security|salt\s+typhoon|attack\s+surface|blast\s+radius|post-quantum|breach|vulnerability)\b",
        re.IGNORECASE,
    ),
    "privacy_impact": re.compile(
        r"\b(?:privacy|metadata|retention|surveillance|minimization|oversight|confidential|personal\s+information)\b",
        re.IGNORECASE,
    ),
}


def _assert_no_automation_floor() -> None:
    if contracts.AUTOMATED_SUBMISSIONS_ALLOWED is not False:
        raise RuntimeError(
            "SAFETY_FLOOR_VIOLATION: AUTOMATED_SUBMISSIONS_ALLOWED must be False."
        )


def tokenize_words(text: str) -> list[str]:
    """Return normalized lowercase word tokens."""
    return _WORD_RE.findall(text.lower())


def word_3grams(text: str) -> set[tuple[str, str, str]]:
    """Build the set of contiguous word 3-gram shingles from text."""
    tokens = tokenize_words(text)
    if len(tokens) < 3:
        return set()
    return {(tokens[i], tokens[i + 1], tokens[i + 2]) for i in range(len(tokens) - 2)}


def jaccard_3gram_similarity(text_a: str, text_b: str) -> float:
    """Compute Jaccard similarity over word 3-grams between two texts."""
    grams_a = word_3grams(text_a)
    grams_b = word_3grams(text_b)
    if not grams_a and not grams_b:
        return 0.0
    if not grams_a or not grams_b:
        # Fallback for ultra-short texts (<3 words): compare token sets conservatively.
        toks_a = set(tokenize_words(text_a))
        toks_b = set(tokenize_words(text_b))
        union_toks = toks_a | toks_b
        return (len(toks_a & toks_b) / len(union_toks)) if union_toks else 0.0
    union = grams_a | grams_b
    return len(grams_a & grams_b) / len(union)


def template_containment_ratio(candidate_text: str, reference_text: str) -> float:
    """Fraction of reference 3-grams embedded verbatim inside `candidate_text` (blocks padding evasion)."""
    cand_grams = word_3grams(candidate_text)
    ref_grams = word_3grams(reference_text)
    if not cand_grams or not ref_grams:
        return 0.0
    return len(cand_grams & ref_grams) / len(ref_grams)


def _is_valid_author_name(author_name: str) -> tuple[bool, str]:
    cleaned = " ".join(author_name.strip().split())
    if not cleaned:
        return False, "author_name must be non-empty."
    if len(cleaned) < 2:
        return False, "author_name is too short to identify a real individual."
    if not any(ch.isalpha() for ch in cleaned):
        return False, "author_name must contain alphabetic characters."

    low = cleaned.lower()
    if low in _PLACEHOLDER_AUTHOR_EXACT:
        return False, f"author_name '{cleaned}' appears to be a placeholder/anonymous/bot value."
    for pat in _PLACEHOLDER_AUTHOR_PATTERNS:
        if pat.search(cleaned):
            return False, f"author_name '{cleaned}' matches a disallowed bot/placeholder pattern."
    return True, ""


def _is_valid_role_context(role_context: str) -> tuple[bool, str]:
    cleaned = " ".join(role_context.strip().split())
    if not cleaned:
        return False, "role_context must be non-empty (e.g., personal or professional context)."
    low = cleaned.lower()
    if low in _PLACEHOLDER_ROLE_EXACT:
        return False, f"role_context '{cleaned}' appears to be a placeholder value."
    words = tokenize_words(cleaned)
    if len(words) < 2:
        return False, "role_context should describe your real personal or professional context (>= 2 words)."
    return True, ""


def validate_authentic_comment(
    author_name: str,
    role_context: str,
    body: str,
    *,
    statutory_factors: Sequence[str] | None = None,
    prior_submissions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate that a consultation draft is authentic, original, non-boilerplate, and manual-only."""
    errors: list[str] = []
    error_details: list[str] = []

    if contracts.AUTOMATED_SUBMISSIONS_ALLOWED is not False:
        errors.append("AUTOMATED_SUBMISSIONS_FORBIDDEN")
        error_details.append("AUTOMATED_SUBMISSIONS_ALLOWED must remain False.")

    cleaned_author = " ".join((author_name or "").strip().split())
    cleaned_role = " ".join((role_context or "").strip().split())
    cleaned_body = (body or "").strip()

    author_ok, author_reason = _is_valid_author_name(cleaned_author)
    if not author_ok:
        errors.append("INVALID_AUTHOR_NAME")
        error_details.append(author_reason)

    role_ok, role_reason = _is_valid_role_context(cleaned_role)
    if not role_ok:
        errors.append("INVALID_ROLE_CONTEXT")
        error_details.append(role_reason)

    selected_factors: list[str] = []
    if statutory_factors is not None:
        invalid_factors: list[str] = []
        for raw_f in statutory_factors:
            if not isinstance(raw_f, str):
                invalid_factors.append(repr(raw_f))
                continue
            norm = raw_f.strip().lower().replace("-", "_").replace(" ", "_")
            if norm in contracts.STATUTORY_GIC_FACTORS:
                if norm not in selected_factors:
                    selected_factors.append(norm)
            elif norm:
                invalid_factors.append(raw_f)
        if invalid_factors:
            errors.append("INVALID_STATUTORY_FACTOR")
            error_details.append(
                f"Unknown statutory factor(s): {', '.join(invalid_factors)}. "
                f"Expected subset of {', '.join(contracts.STATUTORY_GIC_FACTORS)}."
            )

    tokens = tokenize_words(cleaned_body)
    word_count = len(tokens)
    unique_word_count = len(set(tokens))

    if word_count < contracts.COMMENT_MIN_ORIGINAL_WORDS:
        errors.append("INSUFFICIENT_ORIGINAL_WORDS")
        error_details.append(
            f"Comment body has {word_count} words; minimum required is "
            f"{contracts.COMMENT_MIN_ORIGINAL_WORDS} original words."
        )
    elif unique_word_count < 20:
        errors.append("LOW_LEXICAL_DIVERSITY")
        error_details.append(
            f"Comment body has only {unique_word_count} unique words across {word_count} tokens "
            "(repetitive filler detected)."
        )

    # Check both symmetric Jaccard 3-gram similarity AND template containment (defeats padding evasion).
    template_scores: dict[str, float] = {}
    for factor_name, tpl_text in BUILT_IN_REFERENCE_TEMPLATES.items():
        jacc = jaccard_3gram_similarity(cleaned_body, tpl_text)
        cont = template_containment_ratio(cleaned_body, tpl_text)
        template_scores[factor_name] = max(jacc, cont)
    combined_templates = "\n".join(BUILT_IN_REFERENCE_TEMPLATES.values())
    template_scores["_combined_templates"] = max(
        jaccard_3gram_similarity(cleaned_body, combined_templates),
        template_containment_ratio(cleaned_body, combined_templates),
    )
    max_template_similarity = max(template_scores.values()) if template_scores else 0.0

    # Check Jaccard 3-gram similarity and containment against any prior submissions.
    prior_scores: list[float] = [
        max(
            jaccard_3gram_similarity(cleaned_body, prior_text),
            template_containment_ratio(cleaned_body, prior_text),
        )
        for prior_text in (prior_submissions or [])
        if isinstance(prior_text, str) and prior_text.strip()
    ]
    max_prior_similarity = max(prior_scores) if prior_scores else 0.0

    max_similarity = max(max_template_similarity, max_prior_similarity)
    if max_similarity > contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY:
        errors.append("BOILERPLATE_DETECTED")
        source = (
            "prior submission"
            if max_prior_similarity >= max_template_similarity
            else "built-in reference template"
        )
        error_details.append(
            f"3-gram Jaccard similarity {max_similarity:.4f} against {source} exceeds "
            f"maximum allowed {contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY:.2f}."
        )

    detected_factors = [
        factor
        for factor in contracts.STATUTORY_GIC_FACTORS
        if _FACTOR_HINTS[factor].search(cleaned_body)
    ]

    valid = len(errors) == 0
    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "automated_submissions_allowed": contracts.AUTOMATED_SUBMISSIONS_ALLOWED,
        "verdict": "GO" if valid else "NO_GO",
        "valid": valid,
        "errors": errors,
        "error_details": error_details,
        "author_name": cleaned_author,
        "role_context": cleaned_role,
        "statutory_factors": selected_factors if selected_factors else detected_factors,
        "detected_factors": detected_factors,
        "metrics": {
            "word_count": word_count,
            "unique_word_count": unique_word_count,
            "min_original_words": contracts.COMMENT_MIN_ORIGINAL_WORDS,
            "max_template_similarity": round(max_template_similarity, 4),
            "max_prior_similarity": round(max_prior_similarity, 4),
            "max_similarity": round(max_similarity, 4),
            "max_allowed_similarity": contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY,
        },
    }


def render_submission_markdown(
    author_name: str,
    role_context: str,
    body: str,
    statutory_factors: Sequence[str] | None = None,
    target: str = "gazette_part_1",
    *,
    prior_submissions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate and render local Markdown ready for manual review and direct submission."""
    _assert_no_automation_floor()

    validation = validate_authentic_comment(
        author_name=author_name,
        role_context=role_context,
        body=body,
        statutory_factors=statutory_factors,
        prior_submissions=prior_submissions,
    )

    target_norm = (target or "gazette_part_1").strip().lower()
    if target_norm in {"gazette", "gazette_part_1", "canada_gazette"}:
        target_label = "Canada Gazette, Part I — Public Consultation"
        manual_url = GAZETTE_PART_1_URL
        manual_note = (
            "Review this draft carefully, then submit it manually yourself via the official "
            f"Canada Gazette consultation portal ({GAZETTE_PART_1_URL})."
        )
    elif target_norm in {"mp", "mp_letter", "parliament"}:
        target_label = "Constituency Member of Parliament Correspondence"
        manual_url = PARLIAMENT_MP_FINDER_URL
        manual_note = (
            "Review this draft carefully, locate your Member of Parliament via "
            f"{PARLIAMENT_MP_FINDER_URL}, and send it directly under your own name."
        )
    else:
        target_label = f"Manual Public Policy Submission ({target.strip()})"
        manual_url = GAZETTE_PART_1_URL
        manual_note = (
            "Review this draft carefully and submit it manually through the official "
            f"consultation channel ({GAZETTE_PART_1_URL})."
        )

    if not validation["valid"]:
        return {
            "schema_version": contracts.SCHEMA_VERSION,
            "automated_submissions_allowed": contracts.AUTOMATED_SUBMISSIONS_ALLOWED,
            "verdict": "NO_GO",
            "valid": False,
            "target": target_norm,
            "manual_submission_url": manual_url,
            "markdown": None,
            "validation": validation,
        }

    factors_to_list = validation["statutory_factors"]
    if factors_to_list:
        factor_lines = "\n".join(
            f"- {STATUTORY_FACTOR_LABELS.get(f, f)} (`{f}`)" for f in factors_to_list
        )
        factors_section = f"## Statutory Factors Addressed\n{factor_lines}\n\n"
    else:
        factors_section = ""

    cleaned_author = validation["author_name"]
    cleaned_role = validation["role_context"]
    cleaned_body = body.strip()

    markdown = (
        f"# Public Consultation Submission Draft — {target_label}\n\n"
        "> **Manual Submission Only (`AUTOMATED_SUBMISSIONS_ALLOWED = False`):** "
        "This draft was prepared locally for personal review and direct manual submission "
        "by the named author. Do not submit automatically or duplicate across multiple accounts.\n\n"
        "## Submitter Details\n"
        f"- **Author:** {cleaned_author}\n"
        f"- **Role / Context:** {cleaned_role}\n"
        f"- **Submission Channel:** {manual_url}\n\n"
        f"{factors_section}"
        "## Original Submission Text\n\n"
        f"{cleaned_body}\n\n"
        "---\n\n"
        f"**Manual Review Step:** {manual_note}\n"
    )

    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "automated_submissions_allowed": contracts.AUTOMATED_SUBMISSIONS_ALLOWED,
        "verdict": "GO",
        "valid": True,
        "target": target_norm,
        "manual_submission_url": manual_url,
        "markdown": markdown,
        "validation": validation,
    }


def list_reference_templates() -> dict[str, Any]:
    """Return built-in non-submittable study outlines keyed by statutory GiC factor."""
    _assert_no_automation_floor()
    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "automated_submissions_allowed": contracts.AUTOMATED_SUBMISSIONS_ALLOWED,
        "notice": (
            "Reference study outlines only. Do not copy verbatim; submissions exceeding "
            f"{contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY:.2f} 3-gram Jaccard similarity "
            "are rejected with BOILERPLATE_DETECTED."
        ),
        "statutory_gic_factors": list(contracts.STATUTORY_GIC_FACTORS),
        "templates": dict(BUILT_IN_REFERENCE_TEMPLATES),
    }
