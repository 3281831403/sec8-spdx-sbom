"""Regression tests pinning the reported SBOM review defects."""

from __future__ import annotations

import copy
import hashlib

import pytest

from spdxdoc import (
    advance_review,
    build_graph,
    detect_cycle,
    open_review,
    package_verification_code,
    parse_license,
    parse_spdxid,
    review_document,
)

S1 = "11" * 20
S2 = "22" * 20


def _code(*digests):
    return hashlib.sha1("".join(sorted(digests)).encode("ascii")).hexdigest()


def make_document():
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "acme-app",
        "packages": [
            {
                "SPDXID": "SPDXRef-Package",
                "licenseConcluded": "Apache-2.0 AND MIT",
                "licenseDeclared": "Apache-2.0",
                "files": ["SPDXRef-f1", "SPDXRef-f2"],
                "packageVerificationCode": _code(S1, S2),
            }
        ],
        "files": [
            {"SPDXID": "SPDXRef-f1", "sha1": S1, "licenseConcluded": "MIT"},
            {"SPDXID": "SPDXRef-f2", "sha1": S2, "licenseConcluded": "Apache-2.0"},
        ],
        "relationships": [
            {"from": "SPDXRef-DOCUMENT", "type": "DESCRIBES", "to": "SPDXRef-Package"},
            {"from": "SPDXRef-Package", "type": "CONTAINS", "to": "SPDXRef-f1"},
            {"from": "SPDXRef-Package", "type": "CONTAINS", "to": "SPDXRef-f2"},
        ],
    }


# --- verification codes -----------------------------------------------------

def test_verification_code_is_order_independent_and_hashes_hex_text():
    assert package_verification_code([S2, S1]) == _code(S1, S2)
    assert package_verification_code([S1, S2]) == package_verification_code([S2, S1])
    assert package_verification_code([S1]) == hashlib.sha1(S1.encode("ascii")).hexdigest()


def test_declared_verification_code_is_compared():
    assert review_document(make_document())["verified"] is True
    broken = make_document()
    broken["packages"][0]["packageVerificationCode"] = "00" * 20
    with pytest.raises(ValueError, match="mismatch"):
        review_document(broken)


# --- identifiers ------------------------------------------------------------

@pytest.mark.parametrize(
    "bad",
    [
        "SPDXRef-a_b",
        "SPDXRef-a.",
        "SPDXRef-.a",
        "SPDXRef-a-",
        "SPDXRef-a..",
        "SPDXRef-a__b",
        "spdxref-a",
        "SPDXRef-",
        "",
        "Package-1",
    ],
)
def test_identifier_grammar_rejects_underscores_and_boundary_punctuation(bad):
    with pytest.raises(ValueError):
        parse_spdxid(bad)


@pytest.mark.parametrize(
    "good",
    ["SPDXRef-a", "SPDXRef-Package-1", "SPDXRef-1", "SPDXRef-a.b", "SPDXRef-Pkg-2.0-rc1"],
)
def test_identifier_grammar_accepts_valid(good):
    assert parse_spdxid(good) == good


def test_duplicate_identifier_inside_one_document_is_rejected():
    document = make_document()
    document["files"][1]["SPDXID"] = "SPDXRef-f1"
    with pytest.raises(ValueError, match="duplicate"):
        review_document(document)

    document = make_document()
    document["packages"][0]["SPDXID"] = "SPDXRef-f1"
    with pytest.raises(ValueError, match="duplicate"):
        review_document(document)


# --- license expressions ----------------------------------------------------

@pytest.mark.parametrize(
    "expression,expected",
    [
        ("MIT", "MIT"),
        ("MIT OR Apache-2.0 AND GPL-2.0-or-later",
         "MIT OR Apache-2.0 AND GPL-2.0-or-later"),
        ("(MIT OR Apache-2.0) AND GPL-2.0-or-later",
         "(MIT OR Apache-2.0) AND GPL-2.0-or-later"),
        ("MIT OR (Apache-2.0 OR GPL-2.0)", "MIT OR (Apache-2.0 OR GPL-2.0)"),
        ("GPL-2.0-only WITH Classpath-exception-2.0",
         "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("MIT AND Apache-2.0 OR GPL-2.0", "MIT AND Apache-2.0 OR GPL-2.0"),
        ("A AND (B OR C)", "A AND (B OR C)"),
    ],
)
def test_license_normalization_precedence(expression, expected):
    assert parse_license(expression) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "MIT AND",
        "AND MIT",
        "MIT WITH",
        "(MIT OR Apache-2.0",
        "MIT WITH AND",
        "(MIT OR Apache-2.0) WITH Classpath-exception-2.0",
        "MIT; Apache-2.0",
        "MIT XOR Apache-2.0",
        "MIT OR AND Apache",
        "()",
    ],
)
def test_license_rejects_invalid_expressions(bad):
    with pytest.raises(ValueError):
        parse_license(bad)


def test_license_normalization_is_idempotent():
    for expression in (
        "MIT OR Apache-2.0 AND GPL-2.0-or-later",
        "(MIT OR Apache-2.0) AND GPL-2.0-or-later",
        "MIT OR (Apache-2.0 OR GPL-2.0)",
        "GPL-2.0-only WITH Classpath-exception-2.0",
    ):
        once = parse_license(expression)
        assert parse_license(once) == once


# --- relationship graph -----------------------------------------------------

def test_graph_rejects_edges_to_unknown_nodes():
    ids = ["SPDXRef-a", "SPDXRef-b"]
    with pytest.raises(ValueError, match="target"):
        build_graph(ids, [{"from": "SPDXRef-a", "type": "CONTAINS", "to": "SPDXRef-z"}])
    with pytest.raises(ValueError, match="source"):
        build_graph(ids, [{"from": "SPDXRef-z", "type": "CONTAINS", "to": "SPDXRef-a"}])


def test_self_loop_is_detected():
    assert detect_cycle({"SPDXRef-a": ["SPDXRef-a"]}) == ("SPDXRef-a", "SPDXRef-a")


def test_describes_edge_missing_or_duplicate_is_rejected():
    document = make_document()
    document["relationships"] = [
        r for r in document["relationships"] if r["type"] != "DESCRIBES"
    ]
    with pytest.raises(ValueError, match="DESCRIBES"):
        review_document(document)

    document = make_document()
    document["relationships"].append(
        {"from": "SPDXRef-DOCUMENT", "type": "DESCRIBES", "to": "SPDXRef-Package"}
    )
    with pytest.raises(ValueError):
        review_document(document)


def test_describes_edge_must_come_from_the_document():
    document = make_document()
    document["relationships"][0]["from"] = "SPDXRef-f1"
    document["relationships"] = [
        r
        for r in document["relationships"]
        if (r["from"], r["type"], r["to"])
        != ("SPDXRef-Package", "CONTAINS", "SPDXRef-f1")
    ]
    with pytest.raises(ValueError, match="DESCRIBES"):
        review_document(document)


# --- stage machine and atomicity --------------------------------------------

def test_stages_advance_exactly_one_step():
    session = open_review(make_document())
    parsed = advance_review(session, "parsed")
    with pytest.raises(ValueError):
        advance_review(parsed, "licensed")
    with pytest.raises(ValueError):
        advance_review(parsed, "parsed")
    with pytest.raises(ValueError):
        advance_review(parsed, "declared")
    graphed = advance_review(parsed, "graphed")
    licensed = advance_review(graphed, "licensed")
    verified = advance_review(licensed, "verified")
    assert verified["stage"] == "verified"
    assert verified["verified"] is True


def test_failed_stage_leaves_caller_session_unchanged():
    document = make_document()
    document["packages"][0]["packageVerificationCode"] = "00" * 20
    session = open_review(document)
    session = advance_review(session, "parsed")
    session = advance_review(session, "graphed")
    licensed = advance_review(session, "licensed")
    snapshot = copy.deepcopy(licensed)
    with pytest.raises(ValueError):
        advance_review(licensed, "verified")
    assert licensed == snapshot
    assert licensed["stage"] == "licensed"
    assert licensed["verified"] is False


def test_failed_review_does_not_mutate_caller_document():
    document = make_document()
    document["packages"][0]["packageVerificationCode"] = "00" * 20
    snapshot = copy.deepcopy(document)
    with pytest.raises(ValueError):
        review_document(document)
    assert document == snapshot


def test_repeated_reviews_are_consistent():
    assert review_document(make_document()) == review_document(make_document())
