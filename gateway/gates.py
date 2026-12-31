"""Pre-execution gate: validate an uploaded workbook in memory via streaming checks without modifying the file.

- Zip structure checks (EOCD/ZIP64, path traversal, duplicate entries, encrypted entries, symlinks; no custom size or compression-ratio caps);
- Streaming workbook read keeping only Excel format limits (1,048,576 rows, 16,384 columns, 32,767 chars per cell) and a single execution sheet;
- Read autoids and declared step durations from the frozen bytes instead of trusting caller-supplied lists;
- Destructive-command check (matches text rules from domain_grammar.json against command arguments sent to devices, not a command tree; refuses if unreadable);
- Parse back with the framework's own lib/test_xlsx.py parser to catch merged cells, non-empty cells in column J+, formulas or leading `=`, and silent column G mutations.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import io
import math
import posixpath
import re
import struct
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .vendor.cex_core.ist_emit.excel_contract import resolve_execution_sheet
from .vendor.cex_core.scan_destructive import (
    DestructiveRulesUnavailable,
    _split_parameter_parts as _sd_split_parts,
    _unquote_parameter as _unquote_parameter,
    load_patterns,
    scan_lines,
)

# External format limits defined by Microsoft Excel (.xlsx / OOXML specification).
EXCEL_MAX_ROWS = 1_048_576
EXCEL_MAX_COLUMNS = 16_384
EXCEL_MAX_CELL_CHARS = 32_767
SENTINEL_AUTOID = "999999999999999"
_AUTOID_RE = re.compile(r"^\d{12,24}\Z")
_CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)\Z", re.ASCII)
_SINGLE_CMD_METHODS = frozenset({
    "cmd_config", "cmd_enable", "cmd_eng", "cmd_seg_config", "cmd_seg_enable",
    "cmd", "clientc", "clientd", "cliente", "routerb",
})
_SINGLE_CMD_KWARGS = frozenset({"cmd", "command", "timeout", "prompt", "context"})
_NON_DEVICE_OBJECTS = frozenset({
    "test_env", "check_point", "time",
    "clientc", "clientd", "cliente", "routera", "routerb", "server213", "server231", "server232",
})
_NON_CLI_DEVICE_METHODS = frozenset({"table_cell", "capture_start", "capture_stop"})
_DEVICE_SINGLE_CMD_METHODS = frozenset({
    "cmd_config", "cmd_enable", "cmd_eng", "cmd_seg_config", "cmd_seg_enable",
    "cmd", "cmd_without_echo", "repeat_read",
})
_NON_CMD_INIT_KWARGS = frozenset({
    "timeout", "prompt", "context", "until", "pause", "times", "by", "wait", "seconds",
})
_PARSER_LOCK = threading.Lock()
_PARSER_CACHE: dict[tuple[str, int, int], tuple[Any, Any, Any, Any]] = {}


class GateError(ValueError):
    """Workbook rejected; problems lists each reason (in English, for models)."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class FrozenCase:
    data: bytes
    sha256: str
    size: int
    autoids: tuple[str, ...]
    command_lines: tuple[tuple[str, str], ...]
    # Referenced device objects (column E APV_k / Segk_tmp) -> first cell seen; the framework connects
    # using the k-th address in conf [comm] ssh_ips, so the whole workbook fails if conf lacks device k.
    devices: tuple[tuple[str, str], ...] = ()
    managed_execution: dict[str, Any] | None = None
    max_declared_step_s: float = 0.0
    case_steps: tuple[tuple[str, tuple[tuple[int, int | None, str], ...]], ...] = ()
    cell_originals: tuple[tuple[str, str], ...] = ()


# Device table from framework lib/test_xlsx.py: APV_0/1/2 use apv_xlsx(..., k); Seg0/1/2_tmp use
# the segment fixture for ssh_ips[k] in conftest.
_DEVICE_OBJECT_RE = re.compile(r"^(?:APV_(\d+)|Seg(\d+)_tmp)\Z")


def device_index(obj: str) -> int | None:
    """Index of the device in conf required by a column E object; None if not a device under test."""
    match = _DEVICE_OBJECT_RE.match(obj)
    if match is None:
        return None
    return int(match.group(1) or match.group(2))


def _split_parameter_parts(text: str) -> list[str]:
    parts = _sd_split_parts(text)
    if parts is None:
        raise ValueError("unclosed quote in G")
    return parts


def _outside_quote_positions(text: str, target: str) -> list[int]:
    quote: str | None = None
    escaped = False
    hits: list[int] = []
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif quote is not None:
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == target:
            hits.append(idx)
    return hits


def _keyword_split(part: str) -> tuple[str, str] | None:
    hits = _outside_quote_positions(part, "=")
    if not hits:
        return None
    key = part[:hits[0]].strip()
    return (key, part[hits[0] + 1:].strip()) if re.match(r"^[A-Za-z_]\w*\Z", key) else None


def _parse_fallback(data: str, *, coerce_int: bool) -> tuple[list[Any], dict[str, Any]]:
    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    for part in _split_parameter_parts(data):
        kw = _keyword_split(part)
        if kw is None:
            args.append(_unquote_parameter(part))
        else:
            val: Any = _unquote_parameter(kw[1])
            kwargs[kw[0]] = int(val) if (coerce_int and val.isdigit()) else val
    return args, kwargs


def _get_parameter_fallback(data: str) -> tuple[list[Any], dict[str, Any]]:
    return _parse_fallback(data, coerce_int=True)


def _raw_call_arguments_fallback(data: str, method: str = "") -> tuple[list[Any], dict[str, Any]]:
    if method in ("execute", "cmds_config"):
        return [data], {}
    return _parse_fallback(data, coerce_int=False)


_BUILTIN_NAMES = frozenset(dir(builtins))


def _target_names(target: ast.AST, *, include_mutated: bool) -> set[str]:
    out: set[str] = set()
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            out |= _target_names(elt, include_mutated=include_mutated)
    elif isinstance(target, ast.Starred):
        out |= _target_names(target.value, include_mutated=include_mutated)
    elif include_mutated and isinstance(target, (ast.Subscript, ast.Attribute)):
        cur: ast.AST = target.value
        while isinstance(cur, (ast.Subscript, ast.Attribute)):
            cur = cur.value
        if isinstance(cur, ast.Name):
            out.add(cur.id)
    return out


def _root_attr_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, (ast.Subscript, ast.Attribute, ast.Call)):
        if isinstance(cur, ast.Call):
            if not isinstance(cur.func, ast.Attribute):
                return None
            cur = cur.func.value
        else:
            cur = cur.value
    return cur.id if isinstance(cur, ast.Name) else None


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq) and len(test.comparators) == 1):
        return False
    left, right = test.left, test.comparators[0]
    return (
        (isinstance(left, ast.Name) and left.id == "__name__"
         and isinstance(right, ast.Constant) and right.value == "__main__")
        or (isinstance(right, ast.Name) and right.id == "__name__"
            and isinstance(left, ast.Constant) and left.value == "__main__")
    )


def _stmt_targets(stmt: ast.stmt) -> tuple[set[str], set[str], set[str], bool]:
    """Return (bound_names, mutated_names, call_receivers, has_star_import) for a top-level statement."""
    bound: set[str] = set()
    mutated: set[str] = set()
    receivers: set[str] = set()
    has_star = False
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            bound.add(alias.asname or alias.name.split(".")[0])
    elif isinstance(stmt, ast.ImportFrom):
        for alias in stmt.names:
            if alias.name == "*":
                has_star = True
            else:
                bound.add(alias.asname or alias.name)
    elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        bound.add(stmt.name)
    elif isinstance(stmt, ast.Assign):
        for tgt in stmt.targets:
            direct = _target_names(tgt, include_mutated=False)
            bound |= direct
            mutated |= _target_names(tgt, include_mutated=True) - direct
    elif isinstance(stmt, ast.AnnAssign):
        if stmt.value is not None or not isinstance(stmt.target, ast.Name):
            direct = _target_names(stmt.target, include_mutated=False)
            bound |= direct
            mutated |= _target_names(stmt.target, include_mutated=True) - direct
    elif isinstance(stmt, ast.AugAssign):
        mutated |= _target_names(stmt.target, include_mutated=True)
    elif isinstance(stmt, ast.Delete):
        for tgt in stmt.targets:
            mutated |= _target_names(tgt, include_mutated=True)
    elif isinstance(stmt, ast.Expr):
        if isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Attribute):
            root = _root_attr_name(stmt.value.func.value)
            if root is not None:
                receivers.add(root)
    elif isinstance(stmt, ast.If):
        if not _is_main_guard(stmt):
            for child in (*stmt.body, *stmt.orelse):
                cb, cm, cr, cs = _stmt_targets(child)
                bound |= cb
                mutated |= cm
                receivers |= cr
                has_star |= cs
    elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
        for child in (*stmt.body, *stmt.orelse, *stmt.finalbody):
            cb, cm, cr, cs = _stmt_targets(child)
            bound |= cb
            mutated |= cm
            receivers |= cr
            has_star |= cs
        for handler in stmt.handlers:
            for child in handler.body:
                cb, cm, cr, cs = _stmt_targets(child)
                bound |= cb
                mutated |= cm
                receivers |= cr
                has_star |= cs
    elif isinstance(stmt, (ast.For, ast.AsyncFor)):
        direct = _target_names(stmt.target, include_mutated=False)
        bound |= direct
        mutated |= _target_names(stmt.target, include_mutated=True) - direct
        for child in (*stmt.body, *stmt.orelse):
            cb, cm, cr, cs = _stmt_targets(child)
            bound |= cb
            mutated |= cm
            receivers |= cr
            has_star |= cs
    elif isinstance(stmt, ast.While):
        for child in (*stmt.body, *stmt.orelse):
            cb, cm, cr, cs = _stmt_targets(child)
            bound |= cb
            mutated |= cm
            receivers |= cr
            has_star |= cs
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            if item.optional_vars is not None:
                direct = _target_names(item.optional_vars, include_mutated=False)
                bound |= direct
                mutated |= _target_names(item.optional_vars, include_mutated=True) - direct
        for child in stmt.body:
            cb, cm, cr, cs = _stmt_targets(child)
            bound |= cb
            mutated |= cm
            receivers |= cr
            has_star |= cs
    return bound, mutated, receivers, has_star


def _arg_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg is not None:
        names.add(args.vararg.arg)
    if args.kwarg is not None:
        names.add(args.kwarg.arg)
    return names


def _collect_scope_bindings(nodes: list[ast.AST]) -> tuple[set[str], set[str], set[str]]:
    """Collect (bound_names, global_names, nonlocal_names) strictly within one scope body."""
    bound: set[str] = set()
    globals_: set[str] = set()
    nonlocals: set[str] = set()

    def walk(node: ast.AST, in_comp: bool) -> None:
        nonlocal bound
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not in_comp:
                bound.add(node.name)
            for dec in node.decorator_list:
                walk(dec, in_comp)
            if isinstance(node, ast.ClassDef):
                for base in node.bases:
                    walk(base, in_comp)
                for kw in node.keywords:
                    walk(kw.value, in_comp)
            else:
                for val in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
                    walk(val, in_comp)
                for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                    if arg.annotation is not None:
                        walk(arg.annotation, in_comp)
                if node.args.vararg is not None and node.args.vararg.annotation is not None:
                    walk(node.args.vararg.annotation, in_comp)
                if node.args.kwarg is not None and node.args.kwarg.annotation is not None:
                    walk(node.args.kwarg.annotation, in_comp)
                if node.returns is not None:
                    walk(node.returns, in_comp)
            return
        if isinstance(node, ast.Lambda):
            for val in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
                walk(val, in_comp)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            walk(node.generators[0].iter, in_comp)
            for gen in node.generators[1:]:
                walk(gen.iter, True)
            for gen in node.generators:
                for if_clause in gen.ifs:
                    walk(if_clause, True)
            if isinstance(node, ast.DictComp):
                walk(node.key, True)
                walk(node.value, True)
            else:
                walk(node.elt, True)
            return
        if isinstance(node, ast.NamedExpr):
            if isinstance(node.target, ast.Name):
                bound.add(node.target.id)
            walk(node.value, in_comp)
            return
        if in_comp:
            for child in ast.iter_child_nodes(node):
                walk(child, True)
            return
        if isinstance(node, ast.Global):
            globals_.update(node.names)
            return
        if isinstance(node, ast.Nonlocal):
            nonlocals.update(node.names)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".")[0])
            return
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name != "*":
                    bound.add(alias.asname or alias.name)
            return
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                bound |= _target_names(tgt, include_mutated=False)
                walk(tgt, False)
            walk(node.value, False)
            return
        if isinstance(node, ast.AnnAssign):
            bound |= _target_names(node.target, include_mutated=False)
            walk(node.target, False)
            if node.annotation is not None:
                walk(node.annotation, False)
            if node.value is not None:
                walk(node.value, False)
            return
        if isinstance(node, ast.AugAssign):
            bound |= _target_names(node.target, include_mutated=False)
            walk(node.target, False)
            walk(node.value, False)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            bound |= _target_names(node.target, include_mutated=False)
            walk(node.target, False)
            walk(node.iter, False)
            for s in (*node.body, *node.orelse):
                walk(s, False)
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                walk(item.context_expr, False)
                if item.optional_vars is not None:
                    bound |= _target_names(item.optional_vars, include_mutated=False)
                    walk(item.optional_vars, False)
            for s in node.body:
                walk(s, False)
            return
        if isinstance(node, ast.ExceptHandler):
            if node.type is not None:
                walk(node.type, False)
            for s in node.body:
                walk(s, False)
            return
        for child in ast.iter_child_nodes(node):
            walk(child, False)

    for n in nodes:
        walk(n, False)
    return bound, globals_, nonlocals


def _free_names(node: ast.AST) -> set[str]:
    """Collect module-level free variables referenced by node, respecting Python lexical scoping."""
    free: set[str] = set()

    def visit(n: ast.AST, enclosing: frozenset[str], scope_locals: frozenset[str],
              scope_is_class: bool = False) -> None:
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load) and n.id not in scope_locals and n.id not in enclosing:
                free.add(n.id)
            return
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in n.decorator_list:
                visit(dec, enclosing, scope_locals, scope_is_class)
            for val in (*n.args.defaults, *(d for d in n.args.kw_defaults if d is not None)):
                visit(val, enclosing, scope_locals, scope_is_class)
            for arg in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs):
                if arg.annotation is not None:
                    visit(arg.annotation, enclosing, scope_locals, scope_is_class)
            if n.args.vararg is not None and n.args.vararg.annotation is not None:
                visit(n.args.vararg.annotation, enclosing, scope_locals, scope_is_class)
            if n.args.kwarg is not None and n.args.kwarg.annotation is not None:
                visit(n.args.kwarg.annotation, enclosing, scope_locals, scope_is_class)
            if n.returns is not None:
                visit(n.returns, enclosing, scope_locals, scope_is_class)
            body_bound, body_globals, body_nonlocals = _collect_scope_bindings(n.body)
            inner_locals = frozenset((_arg_names(n.args) | body_bound) - body_globals - body_nonlocals)
            inner_enclosing = enclosing - body_globals
            nested_enclosing = (enclosing | inner_locals) - body_globals
            for stmt in n.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    visit(stmt, nested_enclosing, frozenset())
                else:
                    visit(stmt, inner_enclosing, inner_locals)
            return
        if isinstance(n, ast.Lambda):
            for val in (*n.args.defaults, *(d for d in n.args.kw_defaults if d is not None)):
                visit(val, enclosing, scope_locals, scope_is_class)
            body_bound, body_globals, body_nonlocals = _collect_scope_bindings([n.body])
            inner_locals = frozenset((_arg_names(n.args) | body_bound) - body_globals - body_nonlocals)
            inner_enclosing = enclosing - body_globals
            visit(n.body, inner_enclosing, inner_locals)
            return
        if isinstance(n, ast.ClassDef):
            for dec in n.decorator_list:
                visit(dec, enclosing, scope_locals, scope_is_class)
            for base in n.bases:
                visit(base, enclosing, scope_locals, scope_is_class)
            for kw in n.keywords:
                visit(kw.value, enclosing, scope_locals, scope_is_class)
            cls_bound, cls_globals, cls_nonlocals = _collect_scope_bindings(n.body)
            cls_locals = frozenset(cls_bound - cls_globals - cls_nonlocals)
            outer_for_methods = enclosing - cls_globals
            for stmt in n.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    visit(stmt, outer_for_methods, frozenset())
                else:
                    visit(stmt, outer_for_methods, cls_locals, scope_is_class=True)
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            visit(n.generators[0].iter, enclosing, scope_locals, scope_is_class)
            comp_locals: set[str] = set()
            comp_scope = frozenset() if scope_is_class else scope_locals
            for gen_i, gen in enumerate(n.generators):
                if gen_i > 0:
                    visit(gen.iter, enclosing, comp_scope | comp_locals)
                comp_locals |= _target_names(gen.target, include_mutated=False)
                for if_clause in gen.ifs:
                    visit(if_clause, enclosing, comp_scope | comp_locals)
            merged_locals = comp_scope | comp_locals
            if isinstance(n, ast.DictComp):
                visit(n.key, enclosing, merged_locals)
                visit(n.value, enclosing, merged_locals)
            else:
                visit(n.elt, enclosing, merged_locals)
            return
        if isinstance(n, ast.ExceptHandler):
            if n.type is not None:
                visit(n.type, enclosing, scope_locals, scope_is_class)
            handler_locals = scope_locals | ({n.name} if n.name else set())
            nested_enclosing = enclosing if scope_is_class else (enclosing | handler_locals)
            for stmt in n.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    visit(stmt, nested_enclosing, frozenset())
                else:
                    visit(stmt, enclosing, handler_locals, scope_is_class)
            return
        for child in ast.iter_child_nodes(n):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                next_enclosing = enclosing if scope_is_class else (enclosing | scope_locals)
                visit(child, next_enclosing, frozenset())
            else:
                visit(child, enclosing, scope_locals, scope_is_class)

    visit(node, frozenset(), frozenset())
    return free


def _extract_parser_closure(resolved: Path, required: tuple[str, ...]) -> dict[str, Any]:
    """Load only the transitive AST closure of the required parser definitions from lib/test_xlsx.py
    so unused framework-only top-level imports (such as pytest) do not break the gateway runtime."""
    source = resolved.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(resolved))
    by_name: dict[str, list[int]] = {}
    receivers_by_name: dict[str, list[int]] = {}
    non_import_bound: set[str] = set()
    future_indices: set[int] = set()
    star_import_indices: set[int] = set()
    for idx, node in enumerate(tree.body):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            future_indices.add(idx)
            continue
        bound, mutated, receivers, has_star = _stmt_targets(node)
        if has_star:
            star_import_indices.add(idx)
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            non_import_bound |= bound
        for name in bound | mutated:
            by_name.setdefault(name, []).append(idx)
        for name in receivers:
            receivers_by_name.setdefault(name, []).append(idx)
    for name, idxs in receivers_by_name.items():
        if name in non_import_bound:
            by_name.setdefault(name, []).extend(idxs)

    selected: set[int] = set(future_indices)
    queue: list[str] = list(required)
    seen_names: set[str] = set()
    while queue:
        name = queue.pop()
        if name in seen_names:
            continue
        seen_names.add(name)
        indices = by_name.get(name, ())
        if not indices:
            if name not in _BUILTIN_NAMES and star_import_indices:
                for star_idx in star_import_indices:
                    if star_idx not in selected:
                        selected.add(star_idx)
                        for dep in _free_names(tree.body[star_idx]):
                            if dep not in seen_names:
                                queue.append(dep)
            continue
        for idx in indices:
            if idx in selected:
                continue
            selected.add(idx)
            for dep in _free_names(tree.body[idx]):
                if dep not in seen_names:
                    queue.append(dep)

    module_ast = ast.Module(body=[tree.body[i] for i in sorted(selected)], type_ignores=[])
    ast.fix_missing_locations(module_ast)
    mod_name = f"_cexg_fw_test_xlsx_{hashlib.sha256(str(resolved).encode()).hexdigest()[:12]}"
    ns: dict[str, Any] = {"__name__": mod_name, "__file__": str(resolved)}
    exec(compile(module_ast, str(resolved), "exec"), ns)  # noqa: S102
    return ns


def _load_framework_parsers(framework_root: Path | None) -> tuple[Any, Any, Any, Any]:
    if framework_root is None:
        return (_split_parameter_parts, _unquote_parameter,
                _get_parameter_fallback, _raw_call_arguments_fallback)
    path = Path(framework_root) / "lib" / "test_xlsx.py"
    if not path.is_file():
        raise GateError([f"framework parser not found: {path}"])
    resolved = path.resolve()
    st = resolved.stat()
    key = (str(resolved), st.st_mtime_ns, st.st_size)
    required = ("_split_parameter_parts", "_unquote_parameter", "get_parameter", "_raw_call_arguments")
    with _PARSER_LOCK:
        if key in _PARSER_CACHE:
            return _PARSER_CACHE[key]
        root_str = str(Path(framework_root).resolve())
        added = root_str not in sys.path
        if added:
            sys.path.insert(0, root_str)
        try:
            ns = _extract_parser_closure(resolved, required)
        except Exception as exc:  # noqa: BLE001
            raise GateError([f"cannot import framework parser {resolved}: {type(exc).__name__}: {exc}"]) from None
        finally:
            if added and root_str in sys.path:
                sys.path.remove(root_str)
        missing = [attr for attr in required if not callable(ns.get(attr))]
        if missing:
            raise GateError([f"framework parser {resolved} is missing required attribute(s): {', '.join(missing)}"])
        loaded = tuple(ns[attr] for attr in required)
        _PARSER_CACHE[key] = loaded  # type: ignore[assignment]
        return loaded  # type: ignore[return-value]


def _has_empty_comma_slot(text: str) -> bool:
    hits = _outside_quote_positions(text, ",")
    if not hits:
        return False
    bounds = [-1, *hits, len(text)]
    return any(not text[a + 1:b].strip() for a, b in zip(bounds, bounds[1:]))


def _check_g_readback(where: str, method: str, text: str,
                      parsers: tuple[Any, Any, Any, Any]) -> list[str]:
    if method in ("execute", "cmds_config"):
        return []
    split_parts, unquote, get_param, raw_call = parsers
    try:
        parts = split_parts(text)
    except ValueError as exc:
        return [f"{where}: literal {text!r} fails framework _split_parameter_parts ({exc})"]
    out: list[str] = []
    if _has_empty_comma_slot(text):
        out.append(f"{where}: literal {text!r} has an empty positional slot dropped by "
                   f"framework _split_parameter_parts -> {parts!r}")
    try:
        _, gp_kwargs = get_param(text)
        raw_args, raw_kwargs = raw_call(text, method)
    except ValueError as exc:
        return [f"{where}: literal {text!r} for {method} fails framework parser ({exc})"]
    for part in parts:
        kw = _keyword_split(part)
        raw_val = kw[1] if kw is not None else part
        s = raw_val.strip()
        if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
            if unquote(raw_val) != s[1:-1]:
                out.append(f"{where}: literal {text!r} has whitespace inside quotes; "
                           f"framework _unquote_parameter strips {raw_val!r} to {unquote(raw_val)!r}")
            if kw is not None and type(gp_kwargs.get(kw[0])) is int:
                out.append(f"{where}: literal {text!r} quotes digit keyword {kw[0]}={raw_val}; "
                           f"framework get_parameter coerces it to int {gp_kwargs[kw[0]]!r}")
    if any(isinstance(v, str) and r"\," in v for v in (*raw_args, *raw_kwargs.values())):
        out.append(f"{where}: literal {text!r} contains escaped comma '\\,'; "
                   f"framework retains literal backslash as args={raw_args!r}, kwargs={raw_kwargs!r}")
    if method in _SINGLE_CMD_METHODS:
        if len(raw_args) > 1 or (raw_args and any(k in raw_kwargs for k in ("cmd", "command"))):
            out.append(f"{where}: literal {text!r} for {method} has unquoted comma; "
                       f"framework _raw_call_arguments splits it into args={raw_args!r}, kwargs={raw_kwargs!r}")
        bad_kw = [k for k in raw_kwargs if k not in _SINGLE_CMD_KWARGS]
        if bad_kw:
            out.append(f"{where}: literal {text!r} for {method} is split into unexpected keyword "
                       f"argument(s) {bad_kw} by framework _raw_call_arguments "
                       f"(args={raw_args!r}, kwargs={raw_kwargs!r})")
    return out


def framework_arguments(text: str, method: str) -> list[str]:
    """Return each string argument the framework passes to a device method from cell G: execute/cmds_config
    and multi-line cells stay intact; otherwise split on unquoted commas and strip quotes from positional args
    and keyword values (cmd=...). If quotes are unclosed the framework rejects the whole workbook; return raw text."""
    if method in ("execute", "cmds_config") or "\n" in text or "\r" in text:
        return [text]
    try:
        parts = _split_parameter_parts(text)
    except ValueError:
        return [text]
    return [_unquote_parameter(kw[1] if (kw := _keyword_split(part)) else part) for part in parts]


# Installed by the cell component only after its own source and interface checks.
verify_execution_requirements = None


class _DimEntry:
    __slots__ = ("hidden",)

    def __init__(self, hidden: bool) -> None:
        self.hidden = hidden


class _RowDims:
    __slots__ = ("_hidden",)

    def __init__(self, hidden: set[int]) -> None:
        self._hidden = hidden

    def __getitem__(self, key: int) -> _DimEntry:
        return _DimEntry(key in self._hidden)


class _ColDims:
    __slots__ = ("_hidden",)

    def __init__(self, hidden: bool) -> None:
        self._hidden = hidden

    def values(self) -> tuple[_DimEntry, ...]:
        return (_DimEntry(True),) if self._hidden else ()


def _col_index(letters: str) -> int:
    total = 0
    for ch in letters.upper():
        total = total * 26 + (ord(ch) - ord("A") + 1)
    return total


def _validate_zip_structure(data: bytes) -> None:
    """Structural and security checks on the .xlsx ZIP archive without self-imposed size/ratio caps."""
    try:
        tail_start = max(0, len(data) - (65_535 + 22))
        eocd_offset = data.rfind(b"PK\x05\x06", tail_start)
        if eocd_offset < 0 or eocd_offset + 22 > len(data):
            raise GateError(["workbook zip is malformed: end-of-central-directory record not found"])
        (_sig, disk_no, cd_disk, disk_entries, total_entries, cd_size, _cd_off, comment_len) = (
            struct.unpack_from("<4s4H2LH", data, eocd_offset)
        )
        if eocd_offset + 22 + comment_len != len(data):
            raise GateError([
                f"workbook zip is malformed: end-of-central-directory comment length mismatch "
                f"(expected {len(data) - (eocd_offset + 22)}, got {comment_len})"
            ])
        if disk_no != 0 or cd_disk != 0 or disk_entries != total_entries:
            raise GateError([
                f"workbook zip is malformed: multi-disk archive is not supported "
                f"(disk_no={disk_no}, cd_disk={cd_disk}, disk_entries={disk_entries}, total_entries={total_entries})"
            ])
        if total_entries == 0xFFFF or cd_size == 0xFFFFFFFF:
            loc_off = eocd_offset - 20
            if loc_off < 0 or data[loc_off:loc_off + 4] != b"PK\x06\x07":
                raise GateError(["workbook zip is malformed: ZIP64 end-of-central-directory locator not found"])
            _lsig, z64_disk, z64_off, disk_cnt = struct.unpack_from("<4sLQL", data, loc_off)
            if z64_disk != 0 or disk_cnt != 1 or z64_off + 56 > len(data) or data[z64_off:z64_off + 4] != b"PK\x06\x06":
                raise GateError([
                    f"workbook zip is malformed: ZIP64 end-of-central-directory record missing or multi-disk "
                    f"(z64_disk={z64_disk}, disk_cnt={disk_cnt}, z64_off={z64_off})"
                ])
            (_zsig, z64_rec_size, _mb, _nd, z64_d, z64_cd, z64_de, z64_te, _z64_cs, _z64_co) = (
                struct.unpack_from("<4sQ2H2L4Q", data, z64_off)
            )
            if z64_rec_size < 44 or z64_d != 0 or z64_cd != 0 or z64_de != z64_te:
                raise GateError([
                    f"workbook zip is malformed: ZIP64 end-of-central-directory record invalid or multi-disk "
                    f"(size={z64_rec_size}, disk={z64_d}, cd_disk={z64_cd}, "
                    f"disk_entries={z64_de}, total_entries={z64_te})"
                ])
    except GateError:
        raise
    except (struct.error, OverflowError, IndexError) as exc:
        raise GateError([f"workbook zip is malformed: {type(exc).__name__}: {exc}"]) from None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise GateError(["workbook zip has duplicate members"])
            for info in infos:
                name = info.filename
                if not name or name.startswith(("/", "\\")) or ".." in name.split("/") or "\\" in name or "\x00" in name:
                    raise GateError(["workbook zip has a member path outside the archive"])
                if info.flag_bits & 0x1:
                    raise GateError(["workbook zip has encrypted members"])
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise GateError(["workbook zip has symlink members"])
    except GateError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError) as exc:
        raise GateError([f"workbook zip is malformed: {type(exc).__name__}: {exc}"]) from None


def _scan_sheets_xml(data: bytes) -> dict[str, dict[str, Any]]:
    """Single-pass O(1)-memory XML scan per worksheet: merged cells, hidden rows/cols, and Excel row/col limits."""
    meta: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = set(archive.namelist())
        if "xl/workbook.xml" not in members:
            return meta
        rels: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in members:
            try:
                rels_root = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
                for rel in rels_root:
                    rid = rel.attrib.get("Id", "")
                    target = rel.attrib.get("Target", "")
                    if rid and target:
                        norm = target.lstrip("/")
                        if not norm.startswith("xl/"):
                            norm = posixpath.normpath(posixpath.join("xl", norm))
                        rels[rid] = norm
            except ET.ParseError:
                return meta
        sheets: list[tuple[str, str]] = []
        try:
            wb_root = ET.fromstring(archive.read("xl/workbook.xml"))
            for elem in wb_root.iter():
                if elem.tag.rsplit("}", 1)[-1] == "sheet":
                    title = elem.attrib.get("name", "")
                    rid = next((v for k, v in elem.attrib.items() if k.rsplit("}", 1)[-1] == "id"), "")
                    target = rels.get(rid, "")
                    if title and target in members:
                        sheets.append((title, target))
        except ET.ParseError:
            return meta
        for title, target in sheets:
            merged: list[str] = []
            hidden_rows: set[int] = set()
            hidden_cols = False
            max_row = 0
            max_col = 0
            cur_row = 0
            cur_col = 0
            row_depth = 0
            try:
                with archive.open(target) as stream:
                    for event, elem in ET.iterparse(stream, events=("start", "end")):
                        tag = elem.tag.rsplit("}", 1)[-1]
                        if event == "start":
                            if tag == "row":
                                if row_depth > 0:
                                    raise GateError([
                                        f"sheet {title!r} has nested <row> elements"
                                    ])
                                r_attr = elem.attrib.get("r", "")
                                if r_attr:
                                    if not (r_attr.isascii() and r_attr.isdigit()) or int(r_attr) < 1:
                                        raise GateError([
                                            f"sheet {title!r} has invalid row number {r_attr!r}"
                                        ])
                                    new_row = int(r_attr)
                                    if new_row <= cur_row:
                                        raise GateError([
                                            f"sheet {title!r} has duplicate or out-of-order row {new_row} after row {cur_row}"
                                        ])
                                    cur_row = new_row
                                else:
                                    cur_row += 1
                                if cur_row > EXCEL_MAX_ROWS:
                                    raise GateError([
                                        f"sheet {title!r} row {cur_row} exceeds Excel limit of {EXCEL_MAX_ROWS:,} rows"
                                    ])
                                if cur_row > max_row:
                                    max_row = cur_row
                                if elem.attrib.get("hidden") in ("1", "true", "True"):
                                    hidden_rows.add(cur_row)
                                cur_col = 0
                                row_depth += 1
                            continue
                        if tag == "mergeCell":
                            ref = elem.attrib.get("ref", "")
                            if ref:
                                merged.append(ref)
                            elem.clear()
                        elif tag == "col":
                            if elem.attrib.get("hidden") in ("1", "true", "True"):
                                hidden_cols = True
                            elem.clear()
                        elif tag == "c":
                            if row_depth == 0:
                                raise GateError([
                                    f"sheet {title!r} has <c> element outside <row>"
                                ])
                            ref = elem.attrib.get("r", "")
                            if ref:
                                m = _CELL_REF_RE.match(ref)
                                if not m:
                                    raise GateError([
                                        f"sheet {title!r} has malformed cell reference {ref!r}"
                                    ])
                                c_idx = _col_index(m.group(1))
                                r_idx = int(m.group(2))
                                if r_idx != cur_row:
                                    raise GateError([
                                        f"sheet {title!r} cell {ref} does not match parent row {cur_row}"
                                    ])
                                if c_idx <= cur_col:
                                    raise GateError([
                                        f"sheet {title!r} cell {ref} has duplicate or out-of-order column in row {cur_row}"
                                    ])
                                cur_col = c_idx
                            else:
                                cur_col += 1
                                c_idx = cur_col
                                r_idx = cur_row
                            if r_idx > EXCEL_MAX_ROWS:
                                raise GateError([
                                    f"sheet {title!r} cell {ref or f'R{r_idx}C{c_idx}'} exceeds Excel limit of {EXCEL_MAX_ROWS:,} rows"
                                ])
                            if c_idx > EXCEL_MAX_COLUMNS:
                                raise GateError([
                                    f"sheet {title!r} cell {ref or f'R{r_idx}C{c_idx}'} exceeds Excel limit of {EXCEL_MAX_COLUMNS:,} columns"
                                ])
                            if r_idx > max_row:
                                max_row = r_idx
                            if c_idx > max_col:
                                max_col = c_idx
                            elem.clear()
                        elif tag == "row":
                            row_depth = max(0, row_depth - 1)
                            elem.clear()
            except GateError:
                raise
            except ET.ParseError as exc:
                raise GateError([f"sheet {title!r} XML is malformed: {exc}"]) from None
            meta[title] = {
                "merged_cells": merged,
                "hidden_rows": hidden_rows,
                "hidden_cols": hidden_cols,
                "max_row": max_row,
                "max_col": max_col,
            }
    return meta


def _pos_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    s = str(value).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        s = s[1:-1].strip()
    try:
        num = float(s)
    except ValueError:
        return default
    return num if (math.isfinite(num) and num > 0) else default


def _declared_step_seconds(device: str, method: str, text: str,
                           parsers: tuple[Any, Any, Any, Any]) -> float:
    """Deterministic declared duration/timeout of one workbook row (seconds), or 0.0 when none is declared."""
    _, _, _, raw_call = parsers
    if device == "time" and method == "sleep":
        direct = _pos_float(text, 0.0)
        if direct > 0:
            return direct
        try:
            args, kwargs = raw_call(text, method)
        except ValueError:
            return 0.0
        for key in ("seconds", "secs", "timeout", "wait"):
            val = _pos_float(kwargs.get(key), 0.0)
            if val > 0:
                return val
        return _pos_float(args[0], 0.0) if args else 0.0
    try:
        args, kwargs = raw_call(text, method)
    except ValueError:
        return 0.0
    if method == "repeat_read":
        times = _pos_float(kwargs.get("times"), 10.0)
        pause = _pos_float(kwargs.get("pause"), 2.0)
        timeout = _pos_float(kwargs.get("timeout"), 15.0)
        total = times * timeout + max(0.0, times - 1.0) * pause
        return total if (math.isfinite(total) and total > 0) else 0.0
    best = max(
        _pos_float(kwargs.get("timeout"), 0.0),
        _pos_float(kwargs.get("wait"), 0.0),
        _pos_float(kwargs.get("seconds"), 0.0),
    )
    if method == "run_python" and len(args) >= 4:
        best = max(best, _pos_float(args[3], 0.0))
    elif method == "python_output" and len(args) >= 3:
        best = max(best, _pos_float(args[2], 0.0))
    elif method == "capture_start" and len(args) >= 5:
        best = max(best, _pos_float(args[4], 0.0))
    return best if (math.isfinite(best) and best > 0) else 0.0


def _extract_device_command_args(method: str, text: str,
                                 parsers: tuple[Any, Any, Any, Any]) -> list[str]:
    """Extract only the command argument(s) sent to a device from cell G (excluding non-command kwargs)."""
    if method in ("execute", "cmds_config"):
        return [line for line in text.splitlines() if line.strip()]
    try:
        raw_args, raw_kwargs = parsers[3](text, method)
    except ValueError:
        return [line for line in text.splitlines() if line.strip()]
    return _extract_init_command_args(method, raw_args, raw_kwargs)


def _extract_init_command_args(method: str, args: Any, keywords: dict[str, Any]) -> list[str]:
    """Extract command argument(s) sent to a device from a call's parsed args and keyword args."""
    if method in _DEVICE_SINGLE_CMD_METHODS:
        vals: list[Any] = [args[0]] if args else []
        vals.extend(v for k, v in keywords.items() if k not in _NON_CMD_INIT_KWARGS)
    else:
        vals = [*args, *(v for k, v in keywords.items() if k not in _NON_CMD_INIT_KWARGS)]
    return [line for v in vals for line in str(v).splitlines() if line.strip()]


def freeze(data: bytes, *, framework_root: Path | None = None) -> FrozenCase:
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise GateError(["workbook is empty"])
    data = bytes(data)
    _validate_zip_structure(data)
    sheet_meta = _scan_sheets_xml(data)
    parsers = _load_framework_parsers(framework_root)
    from openpyxl import load_workbook
    from openpyxl.utils import get_column_letter

    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=False)
    except Exception as exc:  # noqa: BLE001 — any parse failure is a rejection reason
        raise GateError([f"workbook does not open: {type(exc).__name__}: {exc}"]) from None
    try:
        for sheet in wb.worksheets:
            meta = sheet_meta.get(sheet.title) or {"merged_cells": [], "hidden_rows": set(), "hidden_cols": False, "max_row": 0, "max_col": 0}
            orig_rows = sheet.max_row or 0
            orig_cols = sheet.max_column or 0
            # Never trust worksheet <dimension ref="..."/> under read_only=True: a forged
            # dimension would hide rows/columns that read_only=False still executes.
            # Restore XML-verified bounds so callers (including workbook_protocol.verify) see true max_row/max_column.
            sheet.reset_dimensions()
            s_rows = max(orig_rows, meta["max_row"])
            s_cols = max(orig_cols, meta["max_col"])
            if s_rows > EXCEL_MAX_ROWS:
                raise GateError([f"sheet {sheet.title!r} has {s_rows:,} rows, exceeding Excel limit of {EXCEL_MAX_ROWS:,} rows"])
            if s_cols > EXCEL_MAX_COLUMNS:
                raise GateError([f"sheet {sheet.title!r} has {s_cols:,} columns, exceeding Excel limit of {EXCEL_MAX_COLUMNS:,} columns"])
            if s_rows > 0:
                sheet._max_row = s_rows  # type: ignore[attr-defined]
            if s_cols > 0:
                sheet._max_column = s_cols  # type: ignore[attr-defined]
            if not hasattr(sheet, "row_dimensions"):
                sheet.row_dimensions = _RowDims(meta["hidden_rows"])  # type: ignore[attr-defined]
            if not hasattr(sheet, "column_dimensions"):
                sheet.column_dimensions = _ColDims(meta["hidden_cols"])  # type: ignore[attr-defined]
        try:
            managed = None
            ws, layout = resolve_execution_sheet(wb, allow_legacy=False)
            row1 = next(ws.iter_rows(min_row=1, max_row=1, max_col=9, values_only=True), ())
            c_a1 = row1[0] if len(row1) > 0 else None
            c_b1 = row1[1] if len(row1) > 1 else None
            c_h1 = row1[7] if len(row1) > 7 else None
            is_contract_row = (layout.header_row > 1
                               and str(c_a1 or "").strip() == "IST_EXCEL_CONTRACT")
            has_v2_floor = (is_contract_row and c_h1 is not None
                            and (not isinstance(c_h1, str) or bool(c_h1.strip())))
            if c_b1 == "ist.excel.runtime@2" or "执行要求" in wb.sheetnames or has_v2_floor:
                if not callable(verify_execution_requirements):
                    raise GateError(["this executor has not certified the workbook's run protocol"])
                managed = verify_execution_requirements(wb, ws, layout.header_row)
        except Exception as exc:  # noqa: BLE001
            raise GateError([f"execution sheet does not satisfy the Excel contract: {exc}"]) \
                from None
        ws_meta = sheet_meta.get(ws.title) or {"merged_cells": []}
        issues: list[str] = [f"{ws.title}!{rng}: merged cells on execution sheet are not allowed"
                             for rng in ws_meta["merged_cells"]]
        for other in wb.worksheets:
            if other is ws:
                continue
            for r_no, row in enumerate(other.iter_rows(values_only=True), start=1):
                for c_idx, val in enumerate(row, start=1):
                    if isinstance(val, str) and len(val) > EXCEL_MAX_CELL_CHARS:
                        issues.append(
                            f"{other.title}!{get_column_letter(c_idx)}{r_no}: cell has {len(val)} characters, "
                            f"exceeding Excel limit of {EXCEL_MAX_CELL_CHARS:,} characters"
                        )
        autoids: list[str] = []
        commands: list[tuple[str, str]] = []
        cell_originals: dict[str, str] = {}
        devices: dict[str, str] = {}
        max_step_s = 0.0
        steps_by_case: dict[str, list[tuple[int, int | None, str]]] = {}
        active_case: str | None = None
        # Certified device preparation calls are scanned for command arguments sent to devices.
        if managed is not None:
            for index, (device, method, args, keywords) in enumerate(managed.get('initialization', ())):
                where = f"执行要求!I{index + 2}"
                if device_index(device) is not None:
                    devices.setdefault(device, where)
                if device in _NON_DEVICE_OBJECTS or method in _NON_CLI_DEVICE_METHODS:
                    continue
                init_lines = _extract_init_command_args(method, args, keywords)
                if init_lines:
                    cell_originals.setdefault(where, "\n".join(init_lines))
                    commands.extend((where, line) for line in init_lines)
        # Do not stop at 999999999999999: the framework reads to EOF and runs following rows too
        managed_rows = {step["row"] for group in (managed or {}).get("requirements", {}).values() for step in group}
        for row_no, row in enumerate(ws.iter_rows(values_only=False), start=1):
            vals: list[Any] = [None] * 9
            for pos, cell in enumerate(row, start=1):
                col_idx = getattr(cell, "column", None) or pos
                val = cell.value
                dtype = getattr(cell, "data_type", None)
                coord = f"{get_column_letter(col_idx)}{row_no}"
                if isinstance(val, str) and len(val) > EXCEL_MAX_CELL_CHARS:
                    issues.append(
                        f"{ws.title}!{coord}: cell has {len(val)} characters, "
                        f"exceeding Excel limit of {EXCEL_MAX_CELL_CHARS:,} characters"
                    )
                if dtype == "f" or (isinstance(val, str) and val.startswith("=")):
                    issues.append(
                        f"{ws.title}!{coord}: holds a formula {val!r}; the framework runs its cached value, "
                        f"which this gate cannot check - write the literal value"
                    )
                if row_no >= layout.data_start and col_idx >= 10 and val is not None and (
                    not isinstance(val, str) or val.strip()
                ):
                    issues.append(
                        f"{ws.title}!{coord}: non-empty value {val!r} in column J or beyond is ignored by framework [:9] slice"
                    )
                if 1 <= col_idx <= 9:
                    vals[col_idx - 1] = val
            first = str(vals[0]).strip() if vals[0] is not None else ""
            if _AUTOID_RE.match(first):
                if first != SENTINEL_AUTOID:
                    if first not in autoids:
                        autoids.append(first)
                    active_case = first
                else:
                    active_case = None
            device = str(vals[4] or "").strip()
            if device_index(device) is not None:
                devices.setdefault(device, f"{ws.title}!E{row_no}")
            method = str(vals[5] or "").strip()
            if row_no >= layout.data_start and active_case is not None and (device or method):
                stmt_raw = vals[2]
                stmt_val: int | None = None
                if isinstance(stmt_raw, int) and not isinstance(stmt_raw, bool):
                    stmt_val = stmt_raw
                elif isinstance(stmt_raw, str) and stmt_raw.strip().isdigit():
                    stmt_val = int(stmt_raw.strip())
                desc = str(vals[3] or "").strip()
                steps_by_case.setdefault(active_case, []).append((row_no, stmt_val, desc))
            raw = vals[6]
            if raw is None or not str(raw).strip():
                continue
            where, text = f"{ws.title}!G{row_no}", str(raw)
            if row_no >= layout.data_start and device and device != "check_point":
                issues.extend(_check_g_readback(where, method, text, parsers))
                step_s = _declared_step_seconds(device, method, text, parsers)
                if step_s > max_step_s:
                    max_step_s = step_s
            if (row_no not in managed_rows and device_index(device) is None) or device in _NON_DEVICE_OBJECTS or method in _NON_CLI_DEVICE_METHODS:
                continue
            seen: set[str] = set()
            extracted = _extract_device_command_args(method, text, parsers)
            if extracted:
                cell_originals[where] = text
            for line in extracted:
                if line.strip() and line not in seen:
                    seen.add(line)
                    commands.append((where, line))
        if issues:
            raise GateError(issues)
    finally:
        wb.close()
    if not autoids:
        raise GateError(["execution sheet has no case autoids"])
    frozen_steps = tuple((cid, tuple(steps_by_case.get(cid, ()))) for cid in autoids)
    return FrozenCase(data=data, sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                      autoids=tuple(autoids), command_lines=tuple(commands),
                      devices=tuple(devices.items()), managed_execution=managed,
                      max_declared_step_s=max_step_s, case_steps=frozen_steps,
                      cell_originals=tuple(cell_originals.items()))


def check(frozen: FrozenCase, *, grammar: dict[str, Any] | Path | None,
          device_count: int | None = None) -> None:
    """device_count: number of devices in this test environment's framework conf ([comm] ssh_ips);
    when given, reject workbooks referencing device k (k >= device_count)."""
    problems: list[str] = []
    if device_count is not None:
        for obj, where in frozen.devices:
            index = device_index(obj)
            if index is not None and index >= device_count:
                problems.append(
                    f"{where}: {obj} needs device {index}, but this bed's framework conf lists "
                    f"{device_count} device(s) (APV_0..APV_{device_count - 1}); the framework "
                    "could not reach it and no case in the workbook would run")
    try:
        patterns = load_patterns(grammar if grammar is not None else {})
    except DestructiveRulesUnavailable as exc:
        raise GateError([f"destructive-command rules unavailable, refusing to run: {exc}"]) \
            from None
    originals = dict(frozen.cell_originals)
    reported: set[tuple[str, str]] = set()
    for finding in scan_lines(frozen.command_lines, patterns):
        # Report once if multiple lines/forms in the same cell match the same rule
        if (finding["where"], finding["rule"]) in reported:
            continue
        reported.add((finding["where"], finding["rule"]))
        orig = originals.get(finding["where"], finding["command"])
        actual = finding.get("executed") or finding["command"]
        runs_as = f" (runs as {actual!r})" if actual != orig else ""
        problems.append(f"{finding['where']}: {orig!r}{runs_as} matches destructive "
                        f"rule {finding['rule']!r}; clean up only what the case created")
    if problems:
        raise GateError(problems)
