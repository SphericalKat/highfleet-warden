"""AST-based design linter targeting AI-generated structural slop.

Rules:
- DESIGN001: Unstructured `dict[str, Any]` or 3+ element `tuple[...]` in signatures.
- DESIGN002: Predicate (`is_*`, `should_*`, `has_*`, `can_*`) mutating `self.*` state.
- DESIGN003: Low class cohesion (LCOM4 > 1 disconnected method groups).
- DESIGN004: Shallow single-use private helper (<= 10 lines, 1 call site).
- DESIGN005: Inverted reading order (private helper defined above its first caller).

Suppress a specific line with `# design: ignore[DESIGN001]`.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

PREDICATE_PREFIXES = ("is_", "should_", "has_", "can_")
MUTATING_METHODS = frozenset(
    {
        "add",
        "append",
        "clear",
        "discard",
        "extend",
        "insert",
        "pop",
        "popleft",
        "remove",
        "setdefault",
        "update",
    }
)
INFRA_ATTRS = frozenset({"settings", "_settings", "metrics", "_metrics"})
IGNORE_RE = re.compile(r"#\s*design:\s*ignore\[([A-Z0-9,\s]+)\]")
SHALLOW_MAX_LINES = 10


@dataclass(frozen=True)
class Finding:
    path: Path
    line: int
    code: str
    message: str

    def format(self) -> str:
        return f"{self.path}:{self.line}: {self.code} {self.message}"


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv] if argv else [Path("src")]
    files: list[Path] = []
    for target in targets:
        if target.is_file() and target.suffix == ".py":
            files.append(target)
        elif target.is_dir():
            files.extend(sorted(target.rglob("*.py")))

    findings: list[Finding] = []
    for path in files:
        findings.extend(lint_file(path))

    for finding in sorted(findings, key=lambda f: (str(f.path), f.line, f.code)):
        print(finding.format())

    if findings:
        print(f"\nFound {len(findings)} design issue(s).")
        return 1
    print("All design checks passed!")
    return 0


def lint_file(path: Path) -> list[Finding]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    lines = source.splitlines()
    raw_findings: list[Finding] = []

    raw_findings.extend(_check_signatures(path, tree))
    raw_findings.extend(_check_predicates(path, tree))
    raw_findings.extend(_check_module_helpers(path, tree))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            raw_findings.extend(_check_class_cohesion(path, node))
            raw_findings.extend(_check_class_helpers(path, node))

    kept: list[Finding] = []
    for finding in raw_findings:
        if 1 <= finding.line <= len(lines):
            match = IGNORE_RE.search(lines[finding.line - 1])
            if match and finding.code in {t.strip() for t in match.group(1).split(",")}:
                continue
        kept.append(finding)
    return kept


def _check_signatures(path: Path, tree: ast.Module) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        all_args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        if node.args.vararg:
            all_args.append(node.args.vararg)
        if node.args.kwarg:
            all_args.append(node.args.kwarg)
        findings.extend(
            Finding(
                path,
                arg.lineno,
                "DESIGN001",
                f"Parameter `{arg.arg}` of `{node.name}` uses {reason}; use a typed model.",
            )
            for arg in all_args
            if arg.annotation and (reason := _unstructured_type_reason(arg.annotation))
        )
        if node.returns and (reason := _unstructured_type_reason(node.returns)):
            findings.append(
                Finding(
                    path,
                    node.lineno,
                    "DESIGN001",
                    f"Return type of `{node.name}` uses {reason}; use a typed model.",
                )
            )
    return findings


def _unstructured_type_reason(annotation: ast.expr) -> str | None:
    for node in ast.walk(annotation):
        if not isinstance(node, ast.Subscript):
            continue
        base_name = _annotation_name(node.value)
        if (
            base_name in {"dict", "Dict", "Mapping", "MutableMapping"}
            and isinstance(node.slice, ast.Tuple)
            and len(node.slice.elts) == 2
            and _annotation_name(node.slice.elts[1]) == "Any"
        ):
            return f"`{ast.unparse(node)}`"
        if base_name in {"tuple", "Tuple"} and isinstance(node.slice, ast.Tuple):
            elts = node.slice.elts
            is_variadic = (
                len(elts) == 2 and isinstance(elts[1], ast.Constant) and elts[1].value is Ellipsis
            )
            if not is_variadic and len(elts) >= 3:
                return f"a {len(elts)}-element tuple `{ast.unparse(node)}`"
    return None


def _annotation_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _check_predicates(path: Path, tree: ast.Module) -> list[Finding]:
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith(PREDICATE_PREFIXES):
            continue
        mutated: set[str] = set()
        for stmt in _walk_function_body(node):
            for target in _mutation_targets(stmt):
                cur: ast.expr = target
                while isinstance(cur, ast.Subscript):
                    cur = cur.value
                if (
                    isinstance(cur, ast.Attribute)
                    and isinstance(cur.value, ast.Name)
                    and cur.value.id == "self"
                ):
                    mutated.add(cur.attr)
        if mutated:
            attrs = ", ".join(sorted(mutated))
            findings.append(
                Finding(
                    path,
                    node.lineno,
                    "DESIGN002",
                    f"Predicate `{node.name}` mutates `self` state ({attrs}); separate query from command.",
                )
            )
    return findings


def _mutation_targets(stmt: ast.AST) -> list[ast.expr]:
    if isinstance(stmt, ast.Assign):
        return list(stmt.targets)
    if isinstance(stmt, (ast.AugAssign, ast.AnnAssign)):
        return [stmt.target]
    if isinstance(stmt, ast.Delete):
        return list(stmt.targets)
    if (
        isinstance(stmt, ast.Call)
        and isinstance(stmt.func, ast.Attribute)
        and stmt.func.attr in MUTATING_METHODS
    ):
        return [stmt.func.value]
    return []


def _walk_function_body(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    stack: list[ast.AST] = list(fn.body)
    while stack:
        cur = stack.pop()
        nodes.append(cur)
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return nodes


def _check_class_cohesion(path: Path, cls: ast.ClassDef) -> list[Finding]:
    if any(_annotation_name(base) == "Protocol" for base in cls.bases):
        return []
    methods = [
        node
        for node in cls.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and not (node.name.startswith("__") and node.name.endswith("__"))
        and not _has_decorator(node, {"staticmethod", "classmethod"})
    ]
    if len(methods) < 2:
        return []

    method_names = {m.name for m in methods}
    attrs_by_method, calls_by_method = _collect_method_links(methods, method_names)
    adj: dict[str, set[str]] = defaultdict(set)
    names = [m.name for m in methods]
    for i, m1 in enumerate(names):
        for m2 in names[i + 1 :]:
            if (
                (attrs_by_method[m1] & attrs_by_method[m2])
                or m2 in calls_by_method[m1]
                or m1 in calls_by_method[m2]
            ):
                adj[m1].add(m2)
                adj[m2].add(m1)

    components = _connected_components(names, adj)
    if len(components) <= 1:
        return []

    groups = "; ".join(", ".join(comp) for comp in components)
    return [
        Finding(
            path,
            cls.lineno,
            "DESIGN003",
            f"Class `{cls.name}` has {len(components)} disconnected method groups (LCOM4={len(components)}): {groups}.",
        )
    ]


def _collect_method_links(
    methods: list[ast.FunctionDef | ast.AsyncFunctionDef],
    method_names: set[str],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    attrs_by_method: dict[str, set[str]] = {}
    calls_by_method: dict[str, set[str]] = {}
    for method in methods:
        attrs: set[str] = set()
        calls: set[str] = set()
        for node in _walk_function_body(method):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
            ):
                if node.attr in method_names:
                    calls.add(node.attr)
                elif node.attr not in INFRA_ATTRS:
                    attrs.add(node.attr)
        attrs_by_method[method.name] = attrs
        calls_by_method[method.name] = calls
    return attrs_by_method, calls_by_method


def _connected_components(nodes: list[str], adj: dict[str, set[str]]) -> list[list[str]]:
    seen: set[str] = set()
    components: list[list[str]] = []
    for start in nodes:
        if start in seen:
            continue
        comp: list[str] = []
        stack = [start]
        seen.add(start)
        while stack:
            cur = stack.pop()
            comp.append(cur)
            for nxt in adj[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        components.append(sorted(comp))
    return components


def _check_class_helpers(path: Path, cls: ast.ClassDef) -> list[Finding]:
    methods = [
        node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    call_lines_by_helper: dict[str, list[int]] = defaultdict(list)

    for method in methods:
        for node in _walk_function_body(method):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
                and node.attr.startswith("_")
                and not node.attr.endswith("__")
            ):
                call_lines_by_helper[node.attr].append(node.lineno)

    findings: list[Finding] = []
    for method in methods:
        if not (method.name.startswith("_") and not method.name.endswith("__")):
            continue
        if _has_decorator(method, {"property"}):
            continue
        call_lines = call_lines_by_helper.get(method.name, [])
        body_lines = (method.end_lineno or method.lineno) - method.lineno
        if len(call_lines) == 1 and body_lines <= SHALLOW_MAX_LINES:
            findings.append(
                Finding(
                    path,
                    method.lineno,
                    "DESIGN004",
                    f"Private method `{cls.name}.{method.name}` is {body_lines} lines with 1 call site; consider inlining.",
                )
            )
        if call_lines and method.lineno < min(call_lines):
            findings.append(
                Finding(
                    path,
                    method.lineno,
                    "DESIGN005",
                    f"Private method `{cls.name}.{method.name}` is defined above its first caller (line {min(call_lines)}); place helpers below callers.",
                )
            )
    return findings


def _check_module_helpers(path: Path, tree: ast.Module) -> list[Finding]:
    top_funcs = [
        node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    private_names = {
        fn.name for fn in top_funcs if fn.name.startswith("_") and not fn.name.endswith("__")
    }
    if not private_names:
        return []

    ref_lines: dict[str, list[int]] = defaultdict(list)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in private_names:
            ref_lines[node.id].append(node.lineno)

    findings: list[Finding] = []
    for fn in top_funcs:
        if fn.name not in private_names:
            continue
        refs = [
            ln
            for ln in ref_lines[fn.name]
            if not (fn.lineno <= ln <= (fn.end_lineno or fn.lineno))
        ]
        body_lines = (fn.end_lineno or fn.lineno) - fn.lineno
        if len(refs) == 1 and body_lines <= SHALLOW_MAX_LINES:
            findings.append(
                Finding(
                    path,
                    fn.lineno,
                    "DESIGN004",
                    f"Private helper `{fn.name}` is {body_lines} lines with 1 call site; consider inlining.",
                )
            )
        if refs and fn.lineno < min(refs):
            findings.append(
                Finding(
                    path,
                    fn.lineno,
                    "DESIGN005",
                    f"Private helper `{fn.name}` is defined above its first caller (line {min(refs)}); place helpers below callers.",
                )
            )
    return findings


def _has_decorator(fn: ast.FunctionDef | ast.AsyncFunctionDef, names: set[str]) -> bool:
    return any(isinstance(dec, ast.Name) and dec.id in names for dec in fn.decorator_list)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
