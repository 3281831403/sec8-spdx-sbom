"""SPDX 2.3 documents: identifier grammar, license expression parsing, package
verification codes, relationship graphs, cycle detection and the review stage
machine.

A review walks ``declared -> parsed -> graphed -> licensed -> verified`` and a
failed stage leaves the session it was given untouched: every stage builds a
new session from a deep copy and only publishes it on success.
"""

from __future__ import annotations

import copy
import hashlib
import re

STAGES = ("declared", "parsed", "graphed", "licensed", "verified")
RELATIONSHIPS = ("DESCRIBES", "CONTAINS", "DEPENDS_ON", "GENERATED_FROM")
LICENSE_PRECEDENCE = {"or": 1, "and": 2, "with": 3}

# SPDXRef-<id> where <id> starts and ends with an alphanumeric character and
# may contain '.' or '-' internally.  Underscores and leading/trailing
# punctuation are rejected.
_SPDX_ID = re.compile(r"SPDXRef-[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")
_LICENSE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*\Z")
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")


def _text(value, what):
    if not isinstance(value, str) or not value:
        raise ValueError("%s must be a non-empty string" % what)
    return value


def parse_spdxid(text):
    """Validate one SPDX document element identifier."""
    if not isinstance(text, str) or not _SPDX_ID.match(text):
        raise ValueError("not an SPDX identifier: %r" % (text,))
    return text


def _tokenize(text):
    tokens = []
    position = 0
    while position < len(text):
        char = text[position]
        if char in " \t":
            position += 1
        elif char in "()":
            tokens.append((char, char))
            position += 1
        elif char.isalnum() or char in ".+-":
            end = position
            while end < len(text) and (text[end].isalnum() or text[end] in ".+-"):
                end += 1
            word = text[position:end]
            if word in ("AND", "OR", "WITH"):
                tokens.append((word, word))
            else:
                if not _LICENSE_ID.match(word):
                    raise ValueError("bad license identifier: %r" % (word,))
                tokens.append(("id", word))
            position = end
        else:
            raise ValueError("bad character in license expression: %r" % (char,))
    if not tokens:
        raise ValueError("license expression is empty")
    return tokens


def _parse_atom(tokens, position):
    """Parse a primary atom: a license id or a parenthesised expression.

    Returns ``(node, position, bare_id)``; ``bare_id`` is true only for a
    plain license identifier, the only atom a ``WITH`` exception may follow.
    """
    if position >= len(tokens):
        raise ValueError("license expression ends too early")
    kind, value = tokens[position]
    if kind == "(":
        node, position = _parse_or(tokens, position + 1)
        if position >= len(tokens) or tokens[position][0] != ")":
            raise ValueError("unbalanced parenthesis")
        return node, position + 1, False
    if kind == "id":
        return ("id", value), position + 1, True
    raise ValueError("unexpected operator: %r" % (value,))


def _parse_with(tokens, position):
    """Parse an atom optionally followed by ``WITH <exception>``.

    Exception binding has the highest precedence and may only attach to a
    bare license identifier -- never to a parenthesised expression.
    """
    node, position, bare_id = _parse_atom(tokens, position)
    if position < len(tokens) and tokens[position][0] == "WITH":
        if not bare_id:
            raise ValueError(
                "WITH exception may only follow a license identifier, "
                "not a parenthesised expression"
            )
        position += 1
        if position >= len(tokens) or tokens[position][0] != "id":
            raise ValueError("WITH needs an exception identifier")
        node = ("with", node[1], tokens[position][1])
        position += 1
    return node, position


def _parse_and(tokens, position):
    """Parse a sequence of ``AND``-joined terms (AND binds tighter than OR)."""
    node, position = _parse_with(tokens, position)
    while position < len(tokens) and tokens[position][0] == "AND":
        right, position = _parse_with(tokens, position + 1)
        node = ("and", node, right)
    return node, position


def _parse_or(tokens, position):
    """Parse a sequence of ``OR``-joined AND-terms (OR is lowest precedence)."""
    node, position = _parse_and(tokens, position)
    while position < len(tokens) and tokens[position][0] == "OR":
        right, position = _parse_and(tokens, position + 1)
        node = ("or", node, right)
    return node, position


def _render(node, parent=0, right_side=False):
    kind = node[0]
    if kind == "id":
        return node[1]
    if kind == "with":
        return "%s WITH %s" % (node[1], node[2])
    precedence = LICENSE_PRECEDENCE[kind]
    operator = " AND " if kind == "and" else " OR "
    text = _render(node[1], precedence, False) + operator + _render(
        node[2], precedence, True
    )
    if precedence < parent or (precedence == parent and right_side):
        return "(" + text + ")"
    return text


def parse_license(expression):
    """Parse and canonically re-render an SPDX license expression.

    Normalisation honours ``WITH`` (exception) binding first, then ``AND`` over
    ``OR``, inserting parentheses only where the rendered tree would otherwise
    change meaning.  The result is idempotent.
    """
    if not isinstance(expression, str) or not expression.strip():
        raise ValueError("license expression must be a non-empty string")
    tokens = _tokenize(expression)
    node, position = _parse_or(tokens, 0)
    if position != len(tokens):
        raise ValueError("unexpected trailing license tokens")
    return _render(node)


def package_verification_code(sha1_values):
    """Compute the SPDX package verification code over file SHA-1 values.

    The lowercase SHA-1 hex strings are sorted lexicographically before
    concatenation so the result is independent of the caller's input order.
    The concatenated hex *text* is hashed as ASCII; it is not decoded into raw
    bytes first.
    """
    if not isinstance(sha1_values, (list, tuple)) or not sha1_values:
        raise ValueError("a verification code needs at least one file")
    for value in sha1_values:
        if not isinstance(value, str) or not _HEX40.match(value):
            raise ValueError("file SHA-1 values must be lowercase hex")
    digest_text = "".join(sorted(sha1_values))
    return hashlib.sha1(digest_text.encode("ascii")).hexdigest()


def build_graph(ids, relationships):
    """Build the relationship graph over known SPDX identifiers."""
    if not isinstance(ids, (list, tuple, set, frozenset)) or not ids:
        raise ValueError("a graph needs a non-empty identifier set")
    known = set()
    for value in ids:
        known.add(parse_spdxid(value))
    if not isinstance(relationships, (list, tuple)):
        raise ValueError("relationships must be a sequence")
    graph = {node: [] for node in sorted(known)}
    seen = set()
    for relation in relationships:
        if not isinstance(relation, dict) or set(relation) != {"from", "type", "to"}:
            raise ValueError("relations need from, type and to")
        source = parse_spdxid(relation["from"])
        target = parse_spdxid(relation["to"])
        kind = relation["type"]
        if kind not in RELATIONSHIPS:
            raise ValueError("unknown relationship type: %r" % (kind,))
        if source not in known:
            raise ValueError("relationship source is not in the document")
        if target not in known:
            raise ValueError("relationship target is not in the document")
        edge = (source, kind, target)
        if edge in seen:
            raise ValueError("duplicate relationship")
        seen.add(edge)
        graph[source].append(target)
    return graph


def detect_cycle(graph):
    """Return one cycle edge, or None when the graph is acyclic.

    A back-edge to a node currently on the DFS stack closes a cycle; a
    self-loop is the special case where that node is the current node.
    """
    if not isinstance(graph, dict) or not graph:
        raise ValueError("a graph must be a non-empty mapping")
    for node, neighbours in graph.items():
        if not isinstance(neighbours, (list, tuple)):
            raise ValueError("graph edges must be sequences")
        for other in neighbours:
            if other not in graph:
                raise ValueError("graph points at an unknown node")
    colour = {node: 0 for node in graph}

    def visit(node):
        colour[node] = 1
        for other in graph[node]:
            if colour[other] == 1:
                return (node, other)
            if colour[other] == 0:
                found = visit(other)
                if found is not None:
                    return found
        colour[node] = 2
        return None

    for node in graph:
        if colour[node] == 0:
            found = visit(node)
            if found is not None:
                return found
    return None


def open_review(document):
    """Open a document review session in the declared stage."""
    if not isinstance(document, dict):
        raise ValueError("document must be a mapping")
    for key in ("spdxVersion", "SPDXID", "name", "packages", "files", "relationships"):
        if key not in document:
            raise ValueError("document is missing %s" % key)
    if document["spdxVersion"] != "SPDX-2.3":
        raise ValueError("unsupported SPDX version: %r" % (document["spdxVersion"],))
    _text(document["name"], "document name")
    return {
        "stage": "declared",
        "document": copy.deepcopy(document),
        "ids": None,
        "graph": None,
        "licenses": None,
        "verified": False,
    }


def _parse_document(document):
    if document["SPDXID"] != "SPDXRef-DOCUMENT":
        raise ValueError("document identifier must be SPDXRef-DOCUMENT")
    packages = document["packages"]
    files = document["files"]
    if not isinstance(packages, (list, tuple)) or not packages:
        raise ValueError("document needs at least one package")
    if not isinstance(files, (list, tuple)) or not files:
        raise ValueError("document needs at least one file")
    ids = [document["SPDXID"]]
    file_sha1 = {}
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("file entries must be mappings")
        identifier = parse_spdxid(item.get("SPDXID"))
        if identifier in ids:
            raise ValueError("duplicate document identifier: %r" % (identifier,))
        ids.append(identifier)
        digest = item.get("sha1")
        if not isinstance(digest, str) or not _HEX40.match(digest):
            raise ValueError("file %s needs a lowercase SHA-1" % identifier)
        file_sha1[identifier] = digest
        _text(item.get("licenseConcluded"), "file license")
    for item in packages:
        if not isinstance(item, dict):
            raise ValueError("package entries must be mappings")
        identifier = parse_spdxid(item.get("SPDXID"))
        if identifier in ids:
            raise ValueError("duplicate document identifier: %r" % (identifier,))
        ids.append(identifier)
        _text(item.get("licenseConcluded"), "package license")
        if "licenseDeclared" in item:
            _text(item["licenseDeclared"], "declared package license")
        members = item.get("files")
        if not isinstance(members, (list, tuple)) or not members:
            raise ValueError("package %s needs files" % identifier)
        for member in members:
            if member not in file_sha1:
                raise ValueError("package %s lists an unknown file" % identifier)
        code = item.get("packageVerificationCode")
        if not isinstance(code, str) or not _HEX40.match(code):
            raise ValueError("package %s needs a lowercase verification code" % identifier)
    return ids, file_sha1


def advance_review(session, stage, payload=None):
    """Return a new review session moved exactly one stage forward.

    The input session is never modified: work happens on a deep copy and the
    copy is only returned after the stage completes successfully.  If the
    stage raises, the caller's session is exactly as it was on entry.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live review")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("review stages advance exactly one step at a time")
    state = copy.deepcopy(session)
    document = state["document"]
    if stage == "parsed":
        if payload is not None:
            raise ValueError("parsing takes no payload")
        state["ids"], state["file_sha1"] = _parse_document(document)
    elif stage == "graphed":
        if payload is not None:
            raise ValueError("graphing takes no payload")
        graph = build_graph(state["ids"], document["relationships"])
        cycle = detect_cycle(graph)
        if cycle is not None:
            raise ValueError("relationship graph is cyclic: %r" % (cycle,))
        for item in document["packages"]:
            described = [
                relation
                for relation in document["relationships"]
                if relation["type"] == "DESCRIBES"
                and relation["from"] == document["SPDXID"]
                and relation["to"] == item["SPDXID"]
            ]
            if len(described) != 1:
                raise ValueError(
                    "every package needs exactly one DESCRIBES edge from the "
                    "document identifier"
                )
        state["graph"] = graph
    elif stage == "licensed":
        if payload is not None:
            raise ValueError("licensing takes no payload")
        expressions = []
        for item in document["packages"]:
            expressions.append(parse_license(item["licenseConcluded"]))
            if "licenseDeclared" in item:
                expressions.append(parse_license(item["licenseDeclared"]))
        for item in document["files"]:
            expressions.append(parse_license(item["licenseConcluded"]))
        state["licenses"] = expressions
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        for item in document["packages"]:
            digests = [state["file_sha1"][member] for member in item["files"]]
            computed = package_verification_code(digests)
            declared = item["packageVerificationCode"]
            if computed != declared:
                raise ValueError(
                    "package %s verification code mismatch: declared %s, "
                    "computed %s" % (item["SPDXID"], declared, computed)
                )
        state["verified"] = True
    state["stage"] = stage
    return state


def review_document(document):
    """Run the whole document review pipeline in one call."""
    session = open_review(document)
    session = advance_review(session, "parsed")
    session = advance_review(session, "graphed")
    session = advance_review(session, "licensed")
    session = advance_review(session, "verified")
    return {
        "verified": True,
        "ids": list(session["ids"]),
        "licenses": list(session["licenses"]),
        "packages": len(session["document"]["packages"]),
        "files": len(session["document"]["files"]),
    }
