"""Public contract tests for SPDX 2.3 document review."""

from __future__ import annotations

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


def _pvc(*digests):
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
                "packageVerificationCode": _pvc(S1, S2),
            }
        ],
        "files": [
            {"SPDXID": "SPDXRef-f1", "sha1": S1, "licenseConcluded": "MIT"},
            {"SPDXID": "SPDXRef-f2", "sha1": S2, "licenseConcluded": "Apache-2.0"},
        ],
        "relationships": [
            {
                "from": "SPDXRef-DOCUMENT",
                "type": "DESCRIBES",
                "to": "SPDXRef-Package",
            },
            {"from": "SPDXRef-Package", "type": "CONTAINS", "to": "SPDXRef-f1"},
            {"from": "SPDXRef-Package", "type": "CONTAINS", "to": "SPDXRef-f2"},
        ],
    }


def test_spdx_identifier_grammar() -> None:
    assert parse_spdxid("SPDXRef-Package-1") == "SPDXRef-Package-1"
    assert parse_spdxid("SPDXRef-a") == "SPDXRef-a"
    for bad in (
        "spdxref-a",
        "SPDXRef-",
        "SPDXRef-a_b",
        "SPDXRef-a.",
        "SPDXRef-.a",
        "SPDXRef-a b",
        "",
        "Package-1",
    ):
        with pytest.raises(ValueError):
            parse_spdxid(bad)


def test_license_expressions_keep_precedence() -> None:
    assert parse_license("MIT") == "MIT"
    assert (
        parse_license("MIT OR Apache-2.0 AND GPL-2.0-or-later")
        == "MIT OR Apache-2.0 AND GPL-2.0-or-later"
    )
    assert (
        parse_license("(MIT OR Apache-2.0) AND GPL-2.0-or-later")
        == "(MIT OR Apache-2.0) AND GPL-2.0-or-later"
    )
    assert (
        parse_license("MIT OR (Apache-2.0 OR GPL-2.0)")
        == "MIT OR (Apache-2.0 OR GPL-2.0)"
    )
    assert (
        parse_license("GPL-2.0-only WITH Classpath-exception-2.0")
        == "GPL-2.0-only WITH Classpath-exception-2.0"
    )
    for bad in (
        "",
        "MIT AND",
        "AND MIT",
        "MIT WITH",
        "(MIT OR Apache-2.0",
        "MIT WITH AND",
        "(MIT OR Apache-2.0) WITH Classpath-exception-2.0",
        "MIT; Apache-2.0",
        "MIT XOR Apache-2.0",
    ):
        with pytest.raises(ValueError):
            parse_license(bad)


def test_package_verification_codes() -> None:
    assert package_verification_code([S2, S1]) == _pvc(S1, S2)
    assert package_verification_code([S1]) == hashlib.sha1(S1.encode()).hexdigest()
    with pytest.raises(ValueError):
        package_verification_code([])
    with pytest.raises(ValueError):
        package_verification_code(["AA" * 20])
    with pytest.raises(ValueError):
        package_verification_code([S1, "00"])


def test_graph_building_and_cycles() -> None:
    ids = ["SPDXRef-a", "SPDXRef-b", "SPDXRef-c"]
    graph = build_graph(
        ids,
        [
            {"from": "SPDXRef-a", "type": "CONTAINS", "to": "SPDXRef-b"},
            {"from": "SPDXRef-b", "type": "DEPENDS_ON", "to": "SPDXRef-c"},
        ],
    )
    assert graph["SPDXRef-a"] == ["SPDXRef-b"]
    assert graph["SPDXRef-c"] == []
    assert detect_cycle(graph) is None
    with pytest.raises(ValueError):
        build_graph(
            ids,
            [{"from": "SPDXRef-a", "type": "CONTAINS", "to": "SPDXRef-z"}],
        )
    with pytest.raises(ValueError):
        build_graph(
            ids,
            [{"from": "SPDXRef-a", "type": "CONTAINS", "to": "SPDXRef-b"}]
            + [{"from": "SPDXRef-a", "type": "CONTAINS", "to": "SPDXRef-b"}],
        )
    cyclic = {
        "SPDXRef-a": ["SPDXRef-b"],
        "SPDXRef-b": ["SPDXRef-c"],
        "SPDXRef-c": ["SPDXRef-a"],
    }
    assert detect_cycle(cyclic) == ("SPDXRef-c", "SPDXRef-a")
    self_loop = {"SPDXRef-a": ["SPDXRef-a"]}
    assert detect_cycle(self_loop) == ("SPDXRef-a", "SPDXRef-a")


def test_review_pipeline_is_ordered_and_atomic() -> None:
    document = make_document()
    session = open_review(document)
    assert session["stage"] == "declared"
    parsed = advance_review(session, "parsed")
    with pytest.raises(ValueError):
        advance_review(parsed, "licensed")
    graphed = advance_review(parsed, "graphed")
    licensed = advance_review(graphed, "licensed")
    verified = advance_review(licensed, "verified")
    assert verified["verified"] is True
    assert session["stage"] == "declared"
    assert session["ids"] is None
    result = review_document(document)
    assert result["verified"] is True
    assert result["packages"] == 1
    assert result["files"] == 2
    assert "Apache-2.0 AND MIT" in result["licenses"]
    broken = make_document()
    broken["packages"][0]["packageVerificationCode"] = "00" * 20
    with pytest.raises(ValueError):
        review_document(broken)