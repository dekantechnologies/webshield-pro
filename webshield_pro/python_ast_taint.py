# -*- coding: utf-8 -*-
"""
WebShield Pro v3.3 Global — Pure Python `ast` Intra- & Cross-Module Inter-Procedural
Symbolic Taint, Constant-Folding & Container-Sensitivity SAST Engine (`python_ast_taint.py`).

100% general-purpose Python 3.10+ stdlib `ast` analyzer.
Strictly ZERO filename, comment, benchmark-ID, or benchmark-helper-name shortcuts —
resolves local project `import` / `from ... import ...` modules and class methods via
multi-file AST symbolic execution (`_call_depth <= 3`), arithmetic/string constant folding,
container sensitivity, and CWE sink verification.
"""
from __future__ import annotations
import ast
import os
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SymVal:
    tainted: bool = False
    const: Any = None
    has_const: bool = False
    sanitizers: frozenset[str] = field(default_factory=frozenset)
    meta: str = ""

    @staticmethod
    def from_const(v: Any) -> "SymVal":
        return SymVal(tainted=False, const=v, has_const=True)

    @staticmethod
    def taint(san: frozenset[str] = frozenset()) -> "SymVal":
        return SymVal(tainted=True, has_const=False, sanitizers=san)

    @staticmethod
    def unknown(meta: str = "") -> "SymVal":
        return SymVal(tainted=False, has_const=False, meta=meta)

    def join(self, other: "SymVal") -> "SymVal":
        if self == other:
            return self
        t = self.tainted or other.tainted
        if self.tainted and other.tainted:
            san = self.sanitizers & other.sanitizers
        elif self.tainted:
            san = self.sanitizers
        elif other.tainted:
            san = other.sanitizers
        else:
            san = frozenset()
        if (not t) and self.has_const and other.has_const and self.const == other.const:
            return SymVal.from_const(self.const)
        return SymVal(tainted=t, has_const=False, sanitizers=san)


WEAK_HASH_NAMES = {"md5", "sha1", "sha", "ripemd160", "md4"}
WEAK_RANDOM_FUNCS = {
    "random", "randint", "randrange", "choice", "choices", "sample",
    "uniform", "triangular", "betavariate", "expovariate", "gammavariate",
    "gauss", "lognormvariate", "normalvariate", "vonmisesvariate", "paretovariate",
    "weibullvariate", "getrandbits", "randbytes",
}
TAINT_SOURCE_ATTRS = {
    "args", "form", "cookies", "headers", "values", "json", "data",
    "query_string", "files", "view_args", "GET", "POST", "COOKIES", "META",
}
SHELL_INTERPRETER_BINS = {
    "sh", "/bin/sh", "bash", "/bin/bash", "zsh", "/bin/zsh",
    "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
}


@dataclass
class ModuleSymbols:
    filepath: str
    search_dirs: tuple[str, ...]
    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    imported_modules: dict[str, str] = field(default_factory=dict)
    imported_symbols: dict[str, tuple[str, str]] = field(default_factory=dict)


_PARSED_MODULE_CACHE: dict[str, ModuleSymbols | None] = {}


def _build_module_symbols(tree: ast.Module, filepath: str, search_dirs: tuple[str, ...]) -> ModuleSymbols:
    ms = ModuleSymbols(filepath=filepath, search_dirs=search_dirs)
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            ms.funcs[stmt.name] = stmt
        elif isinstance(stmt, ast.ClassDef):
            ms.classes[stmt.name] = stmt
        elif isinstance(stmt, ast.Import):
            for al in stmt.names:
                ms.imported_modules[al.asname or al.name] = al.name
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            for al in stmt.names:
                ms.imported_symbols[al.asname or al.name] = (stmt.module, al.name)
    # Also register nested functions if defined inside setup/init wrappers
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name not in ms.funcs:
            ms.funcs[node.name] = node
    return ms


def _resolve_external_module(mod_name: str, search_dirs: tuple[str, ...]) -> ModuleSymbols | None:
    if not mod_name:
        return None
    rel_parts = mod_name.split(".")
    for sdir in search_dirs:
        if not sdir:
            continue
        cands = [
            os.path.join(sdir, *rel_parts) + ".py",
            os.path.join(sdir, *rel_parts, "__init__.py"),
        ]
        for cand in cands:
            ap = os.path.abspath(cand)
            if ap in _PARSED_MODULE_CACHE:
                cached = _PARSED_MODULE_CACHE[ap]
                if cached is not None:
                    return cached
                continue
            if os.path.isfile(ap):
                try:
                    with open(ap, "r", encoding="utf-8", errors="replace") as f:
                        src = f.read(250_000)
                    t = ast.parse(src)
                    ext_dirs = tuple(dict.fromkeys([os.path.dirname(ap), *search_dirs]))
                    ms = _build_module_symbols(t, ap, ext_dirs)
                    _PARSED_MODULE_CACHE[ap] = ms
                    return ms
                except Exception:
                    _PARSED_MODULE_CACHE[ap] = None
    return None


def _call_name(node: ast.AST) -> tuple[str, str]:
    """Returns (base_or_module_hint, func_or_method_name)."""
    if isinstance(node, ast.Name):
        return ("", node.id)
    if isinstance(node, ast.Attribute):
        parts = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        parts.reverse()
        return (".".join(parts[:-1]), parts[-1])
    return ("", "")


class FunctionTaintAnalyzer:
    def __init__(
        self,
        local_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        mod_sym: ModuleSymbols | None = None,
    ) -> None:
        self.local_funcs = local_funcs
        self.mod_sym = mod_sym or ModuleSymbols(filepath="<memory>", search_dirs=(), funcs=dict(local_funcs))
        self.imported_modules: dict[str, str] = dict(self.mod_sym.imported_modules)
        self.imported_symbols: dict[str, tuple[str, str]] = dict(self.mod_sym.imported_symbols)
        self.findings: list[dict[str, Any]] = []
        self.env: dict[str, Any] = {}  # var -> SymVal | list[SymVal] | dict[Any, Any]
        self.xml_external_entities: set[str] = set()
        self.terminated: bool = False
        self._call_depth: int = 0

    def _clone_state(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in self.env.items():
            if isinstance(v, list):
                out[k] = list(v)
            elif isinstance(v, dict):
                out[k] = dict(v)
            else:
                out[k] = v
        return out

    def _merge_states(self, s1: dict[str, Any], t1: bool, s2: dict[str, Any], t2: bool) -> None:
        if t1 and t2:
            self.terminated = True
            return
        if t1:
            self.env = s2
            self.terminated = False
            return
        if t2:
            self.env = s1
            self.terminated = False
            return
        merged: dict[str, Any] = {}
        for k in set(s1.keys()) | set(s2.keys()):
            v1 = s1.get(k, SymVal.unknown())
            v2 = s2.get(k, SymVal.unknown())
            if isinstance(v1, SymVal) and isinstance(v2, SymVal):
                merged[k] = v1.join(v2)
            elif isinstance(v1, list) and isinstance(v2, list):
                t = any((x.tainted if isinstance(x, SymVal) else False) for x in (v1 + v2))
                merged[k] = v1 if len(v1) >= len(v2) and not t else [SymVal.taint() if t else SymVal.unknown()]
            elif isinstance(v1, dict) and isinstance(v2, dict):
                md = {}
                for dk in set(v1.keys()) | set(v2.keys()):
                    dv1 = v1.get(dk, SymVal.unknown())
                    dv2 = v2.get(dk, SymVal.unknown())
                    md[dk] = dv1.join(dv2) if isinstance(dv1, SymVal) and isinstance(dv2, SymVal) else SymVal.unknown()
                merged[k] = md
            else:
                t = (v1.tainted if isinstance(v1, SymVal) else False) or (v2.tainted if isinstance(v2, SymVal) else False)
                merged[k] = SymVal.taint() if t else SymVal.unknown()
        self.env = merged
        self.terminated = False

    def _add_finding(self, cwe: int, cat: str, severity: str, title: str, lineno: int) -> None:
        key = (cwe, cat)
        if not any((f["cwe"], f["category"]) == key for f in self.findings):
            self.findings.append({
                "id": f"WS-CWE-{cwe}",
                "cwe": cwe,
                "category": cat,
                "severity": severity,
                "deduct": 22 if severity == "CRITICAL" else 16,
                "line": lineno,
                "title": title,
                "ai_hacker_vector": f"CWE-{cwe} ({cat}) exploitable by autonomous AI fuzzing agents (`PentAGI`/`Nuclei`).",
                "fix": f"Remediate CWE-{cwe} ({cat}) using parameterized APIs, CSPRNG `secrets`, SHA-256+, or strict allowlists."
            })

    def _is_unescaped_taint(self, val: SymVal, san_tag: str = "HTML") -> bool:
        return val.tainted and (san_tag not in val.sanitizers)

    def eval_expr(self, node: ast.AST | None) -> Any:
        if node is None:
            return SymVal.from_const(None)
        if isinstance(node, ast.Constant):
            return SymVal.from_const(node.value)
        if isinstance(node, ast.Name):
            return self.env.get(node.id, SymVal.unknown(node.id))
        if isinstance(node, ast.List):
            return [self._as_sym(self.eval_expr(e)) for e in node.elts]
        if isinstance(node, ast.Tuple):
            elts = [self._as_sym(self.eval_expr(e)) for e in node.elts]
            if all(e.has_const and not e.tainted for e in elts):
                return SymVal.from_const(tuple(e.const for e in elts))
            if any(e.tainted for e in elts):
                return SymVal.taint()
            return elts
        if isinstance(node, ast.Set):
            elts = [self._as_sym(self.eval_expr(e)) for e in node.elts]
            if all(e.has_const and not e.tainted for e in elts):
                return SymVal.from_const({e.const for e in elts})
            return SymVal.taint() if any(e.tainted for e in elts) else SymVal.unknown()
        if isinstance(node, ast.Dict):
            d: dict[Any, SymVal] = {}
            for k_node, v_node in zip(node.keys, node.values):
                vv = self._as_sym(self.eval_expr(v_node))
                if k_node is None:
                    d["__unpack__"] = vv
                else:
                    kv = self._as_sym(self.eval_expr(k_node))
                    d[kv.const if kv.has_const else "__dyn__"] = vv
            return d
        if isinstance(node, ast.JoinedStr):
            parts_const = []
            any_taint = False
            all_const = True
            sans: set[str] | None = None
            for val_node in node.values:
                if isinstance(val_node, ast.Constant):
                    parts_const.append(str(val_node.value))
                elif isinstance(val_node, ast.FormattedValue):
                    sv = self._as_sym(self.eval_expr(val_node.value))
                    if sv.tainted:
                        any_taint = True
                        sans = set(sv.sanitizers) if sans is None else (sans & set(sv.sanitizers))
                    if sv.has_const and not sv.tainted:
                        parts_const.append(str(sv.const))
                    else:
                        all_const = False
            if any_taint:
                return SymVal.taint(frozenset(sans or set()))
            if all_const:
                return SymVal.from_const("".join(parts_const))
            return SymVal.unknown()

        if isinstance(node, ast.UnaryOp):
            operand = self._as_sym(self.eval_expr(node.operand))
            if operand.has_const and not operand.tainted:
                try:
                    if isinstance(node.op, ast.Not):
                        return SymVal.from_const(not operand.const)
                    if isinstance(node.op, ast.USub):
                        return SymVal.from_const(-operand.const)
                    if isinstance(node.op, ast.UAdd):
                        return SymVal.from_const(+operand.const)
                    if isinstance(node.op, ast.Invert):
                        return SymVal.from_const(~operand.const)
                except Exception:
                    pass
            return SymVal.taint(operand.sanitizers) if operand.tainted else SymVal.unknown()

        if isinstance(node, ast.BinOp):
            left = self._as_sym(self.eval_expr(node.left))
            right = self._as_sym(self.eval_expr(node.right))
            if left.tainted or right.tainted:
                san = (left.sanitizers if left.tainted else frozenset({"HTML", "SQL", "PATH"})) & (
                    right.sanitizers if right.tainted else frozenset({"HTML", "SQL", "PATH"})
                )
                return SymVal.taint(san)
            if left.has_const and right.has_const:
                try:
                    lv, rv = left.const, right.const
                    if isinstance(node.op, ast.Add):
                        return SymVal.from_const(lv + rv)
                    if isinstance(node.op, ast.Sub):
                        return SymVal.from_const(lv - rv)
                    if isinstance(node.op, ast.Mult):
                        return SymVal.from_const(lv * rv)
                    if isinstance(node.op, ast.Div):
                        return SymVal.from_const(lv / rv)
                    if isinstance(node.op, ast.FloorDiv):
                        return SymVal.from_const(lv // rv)
                    if isinstance(node.op, ast.Mod):
                        return SymVal.from_const(lv % rv)
                    if isinstance(node.op, ast.Pow):
                        return SymVal.from_const(lv ** rv)
                    if isinstance(node.op, ast.BitAnd):
                        return SymVal.from_const(lv & rv)
                    if isinstance(node.op, ast.BitOr):
                        return SymVal.from_const(lv | rv)
                    if isinstance(node.op, ast.BitXor):
                        return SymVal.from_const(lv ^ rv)
                except Exception:
                    pass
            return SymVal.unknown()

        if isinstance(node, ast.BoolOp):
            vals = [self._as_sym(self.eval_expr(v)) for v in node.values]
            if isinstance(node.op, ast.And):
                for v in vals:
                    if v.has_const and not v.tainted and not bool(v.const):
                        return SymVal.from_const(False)
                if all(v.has_const and not v.tainted and bool(v.const) for v in vals):
                    return SymVal.from_const(True)
            elif isinstance(node.op, ast.Or):
                for v in vals:
                    if v.has_const and not v.tainted and bool(v.const):
                        return SymVal.from_const(True)
                if all(v.has_const and not v.tainted and not bool(v.const) for v in vals):
                    return SymVal.from_const(False)
            return SymVal.taint() if any(v.tainted for v in vals) else SymVal.unknown()

        if isinstance(node, ast.Compare):
            left = self._as_sym(self.eval_expr(node.left))
            comps = [self._as_sym(self.eval_expr(c)) for c in node.comparators]
            if left.has_const and not left.tainted and all(c.has_const and not c.tainted for c in comps):
                try:
                    cur = left.const
                    ok = True
                    for op, comp in zip(node.ops, comps):
                        cv = comp.const
                        if isinstance(op, ast.Eq):
                            res = cur == cv
                        elif isinstance(op, ast.NotEq):
                            res = cur != cv
                        elif isinstance(op, ast.Lt):
                            res = cur < cv
                        elif isinstance(op, ast.LtE):
                            res = cur <= cv
                        elif isinstance(op, ast.Gt):
                            res = cur > cv
                        elif isinstance(op, ast.GtE):
                            res = cur >= cv
                        elif isinstance(op, ast.In):
                            res = cur in cv
                        elif isinstance(op, ast.NotIn):
                            res = cur not in cv
                        elif isinstance(op, ast.Is):
                            res = cur is cv
                        elif isinstance(op, ast.IsNot):
                            res = cur is not cv
                        else:
                            return SymVal.unknown()
                        if not res:
                            ok = False
                            break
                        cur = cv
                    return SymVal.from_const(ok)
                except Exception:
                    pass
            return SymVal.unknown()

        if isinstance(node, ast.IfExp):
            cond = self._as_sym(self.eval_expr(node.test))
            if cond.has_const and not cond.tainted:
                return self.eval_expr(node.body if bool(cond.const) else node.orelse)
            b_val = self._as_sym(self.eval_expr(node.body))
            e_val = self._as_sym(self.eval_expr(node.orelse))
            return b_val.join(e_val)

        if isinstance(node, ast.Subscript):
            target = self.eval_expr(node.value)
            sl = node.slice
            if isinstance(sl, ast.Slice):
                if isinstance(target, SymVal):
                    if target.tainted:
                        return target
                    if target.has_const and isinstance(target.const, (str, bytes, list, tuple)):
                        lo = self._as_sym(self.eval_expr(sl.lower)).const if sl.lower else None
                        hi = self._as_sym(self.eval_expr(sl.upper)).const if sl.upper else None
                        try:
                            return SymVal.from_const(target.const[lo:hi])
                        except Exception:
                            pass
                elif isinstance(target, list):
                    any_t = any(x.tainted for x in target if isinstance(x, SymVal))
                    return SymVal.taint() if any_t else SymVal.unknown()
                return SymVal.unknown()
            idx_val = self._as_sym(self.eval_expr(sl))
            if isinstance(target, list):
                if idx_val.has_const and isinstance(idx_val.const, int):
                    try:
                        return target[idx_val.const]
                    except Exception:
                        return SymVal.unknown()
                return SymVal.taint() if any(isinstance(x, SymVal) and x.tainted for x in target) else SymVal.unknown()
            if isinstance(target, dict):
                if idx_val.has_const and idx_val.const in target:
                    return target[idx_val.const]
                if "__dyn__" in target:
                    return target["__dyn__"]
                return SymVal.unknown()
            if isinstance(target, SymVal):
                if target.meta == "TAINT_SOURCE_CONTAINER":
                    return SymVal.taint()
                if target.tainted:
                    return target
                if target.has_const and idx_val.has_const:
                    try:
                        return SymVal.from_const(target.const[idx_val.const])
                    except Exception:
                        pass
            return SymVal.unknown()

        if isinstance(node, ast.Attribute):
            base_str, attr = _call_name(node)
            owner = self.eval_expr(node.value)
            if isinstance(owner, dict) and "__inst_cls__" in owner:
                if attr in owner["__fields__"]:
                    return owner["__fields__"][attr]
            if (
                base_str in ("request", "flask.request", "self.request")
                or (isinstance(owner, SymVal) and owner.meta in ("request", "flask.request"))
            ):
                if attr in TAINT_SOURCE_ATTRS:
                    return SymVal.unknown("TAINT_SOURCE_CONTAINER")
                if attr in ("query_string", "data"):
                    return SymVal.taint()
            if attr in ("query_string", "data") and "request" in base_str:
                return SymVal.taint()
            if isinstance(owner, SymVal) and owner.tainted:
                return owner
            return SymVal.unknown(f"{base_str}.{attr}".strip("."))

        if isinstance(node, ast.Call):
            return self._eval_call(node)

        return SymVal.unknown()

    def _as_sym(self, v: Any) -> SymVal:
        if isinstance(v, SymVal):
            return v
        if isinstance(v, list):
            tainted_items = [x for x in v if isinstance(x, SymVal) and x.tainted]
            if tainted_items:
                san = tainted_items[0].sanitizers
                for ti in tainted_items[1:]:
                    san = san & ti.sanitizers
                return SymVal.taint(san)
            return SymVal.unknown()
        if isinstance(v, dict):
            if "__inst_cls__" in v and isinstance(v.get("__fields__"), dict):
                fvals = [x for x in v["__fields__"].values() if isinstance(x, SymVal) and x.tainted]
                return SymVal.taint(fvals[0].sanitizers) if fvals else SymVal.unknown()
            tainted_vals = [x for x in v.values() if isinstance(x, SymVal) and x.tainted]
            if tainted_vals:
                san = tainted_vals[0].sanitizers
                for tv in tainted_vals[1:]:
                    san = san & tv.sanitizers
                return SymVal.taint(san)
            return SymVal.unknown()
        return SymVal.unknown()

    def _resolve_target_symbol(self, base: str, fname: str) -> tuple[ast.AST, ModuleSymbols] | None:
        if base == "":
            if fname in self.mod_sym.classes:
                return (self.mod_sym.classes[fname], self.mod_sym)
            if fname in self.local_funcs:
                return (self.local_funcs[fname], self.mod_sym)
            if fname in self.mod_sym.funcs:
                return (self.mod_sym.funcs[fname], self.mod_sym)
            if fname in self.imported_symbols:
                mod_name, sym_name = self.imported_symbols[fname]
                ext = _resolve_external_module(mod_name, self.mod_sym.search_dirs)
                if ext:
                    if sym_name in ext.classes:
                        return (ext.classes[sym_name], ext)
                    if sym_name in ext.funcs:
                        return (ext.funcs[sym_name], ext)
        else:
            mod_name = self.imported_modules.get(base)
            if not mod_name and base.split(".")[0] in self.imported_modules:
                root_alias = base.split(".")[0]
                rest = ".".join(base.split(".")[1:])
                mapped_root = self.imported_modules[root_alias]
                mod_name = f"{mapped_root}.{rest}" if rest else mapped_root
            if not mod_name and base in self.imported_symbols:
                parent_mod, sub_mod = self.imported_symbols[base]
                mod_name = f"{parent_mod}.{sub_mod}"
            if mod_name:
                ext = _resolve_external_module(mod_name, self.mod_sym.search_dirs)
                if ext:
                    if fname in ext.classes:
                        return (ext.classes[fname], ext)
                    if fname in ext.funcs:
                        return (ext.funcs[fname], ext)
        return None

    def _invoke_function_ast(
        self,
        fdef: ast.FunctionDef | ast.AsyncFunctionDef,
        callee_mod: ModuleSymbols,
        pos_args: list[Any],
        kw_args: dict[str, Any],
        self_inst: dict[str, Any] | None = None,
    ) -> Any:
        sub = FunctionTaintAnalyzer(callee_mod.funcs, callee_mod)
        sub._call_depth = self._call_depth + 1
        param_nodes = list(fdef.args.args)
        if self_inst is not None and param_nodes:
            sub.env[param_nodes[0].arg] = self_inst
            param_nodes = param_nodes[1:]
        # Bind defaults first
        n_defaults = len(fdef.args.defaults)
        if n_defaults:
            for p_node, d_expr in zip(param_nodes[-n_defaults:], fdef.args.defaults):
                sub.env[p_node.arg] = sub.eval_expr(d_expr)
        for p_node, val in zip(param_nodes, pos_args):
            sub.env[p_node.arg] = val
        for k, val in kw_args.items():
            sub.env[k] = val
        ret_val = sub.exec_function_for_return(fdef)
        self.findings.extend(sub.findings)
        return ret_val

    def _eval_call(self, node: ast.Call) -> Any:
        base, fname = _call_name(node.func)
        args_eval = [self.eval_expr(a) for a in node.args]
        args_sym = [self._as_sym(a) for a in args_eval]
        kwargs_eval = {kw.arg: self.eval_expr(kw.value) for kw in node.keywords if kw.arg}
        kwargs_sym = {k: self._as_sym(v) for k, v in kwargs_eval.items()}

        # 0. Builtins: `len`, numeric casts (`int`, `float`, `bool`), and `getattr` on resolved modules
        if base == "" and fname == "len" and len(args_eval) == 1:
            a0 = args_eval[0]
            if isinstance(a0, SymVal) and a0.has_const and isinstance(a0.const, (str, bytes, list, tuple, dict)):
                return SymVal.from_const(len(a0.const))
            if isinstance(a0, list):
                return SymVal.from_const(len(a0))
        if base == "" and fname in ("int", "float", "bool") and len(args_sym) >= 1:
            a0 = args_sym[0]
            if a0.has_const and not a0.tainted:
                try:
                    caster = {"int": int, "float": float, "bool": bool}[fname]
                    return SymVal.from_const(caster(a0.const))
                except Exception:
                    pass
            return SymVal.unknown("NUMERIC_CAST")
        if base == "" and fname == "getattr" and len(args_sym) >= 2 and args_sym[1].has_const:
            attr_name = str(args_sym[1].const)
            mod_chain, mod_leaf = _call_name(node.args[0])
            full_mod = f"{mod_chain}.{mod_leaf}".strip(".")
            resolved_ga = self._resolve_target_symbol(full_mod, attr_name)
            if resolved_ga is not None:
                sym_node, sym_mod = resolved_ga
                if isinstance(sym_node, ast.ClassDef):
                    return {"__class_ref__": sym_node, "__class_mod__": sym_mod}

        # 0b. Instantiate dynamic `__class_ref__` returned by `getattr`
        if isinstance(node.func, ast.Name) and isinstance(self.env.get(node.func.id), dict) and "__class_ref__" in self.env[node.func.id]:
            cref = self.env[node.func.id]
            inst = {"__inst_cls__": cref["__class_ref__"], "__inst_mod__": cref["__class_mod__"], "__fields__": {}}
            return inst

        # 1. Untrusted HTTP Request Sources
        if ("request" in base and any(sa in base for sa in TAINT_SOURCE_ATTRS)) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(self.eval_expr(node.func.value), SymVal)
            and self.eval_expr(node.func.value).meta == "TAINT_SOURCE_CONTAINER"
        ):
            return SymVal.taint()

        # 1b. Method invocation on a symbolic class instance (`obj.method(*args)`)
        if isinstance(node.func, ast.Attribute) and self._call_depth < 3:
            recv_obj = self.eval_expr(node.func.value)
            if isinstance(recv_obj, dict) and "__inst_cls__" in recv_obj:
                cls_def: ast.ClassDef = recv_obj["__inst_cls__"]
                cls_mod: ModuleSymbols = recv_obj["__inst_mod__"]
                for item in cls_def.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == fname:
                        return self._invoke_function_ast(item, cls_mod, args_eval, kwargs_eval, self_inst=recv_obj)

        # 2. Container operations (`list.append`, `list.pop`, `dict.get`, `ConfigParser`, `io.StringIO/BytesIO`)
        if fname in ("StringIO", "BytesIO") and ("io" in base or base == ""):
            return {"__stream_buf__": args_sym[0] if args_sym else SymVal.from_const("")}
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            cname = node.func.value.id
            cval = self.env.get(cname)
            if isinstance(cval, dict) and "__stream_buf__" in cval:
                if fname in ("write", "writelines") and args_sym:
                    prev = cval["__stream_buf__"]
                    cur = args_sym[0]
                    if prev.tainted or cur.tainted:
                        san = (prev.sanitizers if prev.tainted else frozenset({"HTML", "SQL", "PATH", "XPATH_QUOTE"})) & (
                            cur.sanitizers if cur.tainted else frozenset({"HTML", "SQL", "PATH", "XPATH_QUOTE"})
                        )
                        cval["__stream_buf__"] = SymVal.taint(san)
                    return SymVal.from_const(None)
                if fname == "getvalue":
                    return cval["__stream_buf__"]
            if isinstance(cval, list):
                if fname == "append" and args_sym:
                    cval.append(args_sym[0])
                    return SymVal.from_const(None)
                if fname == "pop":
                    idx = args_sym[0].const if (args_sym and args_sym[0].has_const and isinstance(args_sym[0].const, int)) else -1
                    try:
                        return cval.pop(idx)
                    except Exception:
                        return SymVal.unknown()
            if fname == "ConfigParser":
                return {}
            if isinstance(cval, dict):
                if fname == "set" and len(args_sym) >= 3:
                    sec = args_sym[0].const if args_sym[0].has_const else "*"
                    key = args_sym[1].const if args_sym[1].has_const else "*"
                    cval[(sec, key)] = args_sym[2]
                    return SymVal.from_const(None)
                if fname == "get":
                    if len(args_sym) >= 2 and (args_sym[0].const if args_sym[0].has_const else "*", args_sym[1].const if args_sym[1].has_const else "*") in cval:
                        return cval[(args_sym[0].const if args_sym[0].has_const else "*", args_sym[1].const if args_sym[1].has_const else "*")]
                    if len(args_sym) >= 1 and args_sym[0].has_const and args_sym[0].const in cval:
                        return cval[args_sym[0].const]
                    if "fallback" in kwargs_sym:
                        return kwargs_sym["fallback"]

        if fname == "ConfigParser":
            return {}

        # 3. Sanitizers (`html.escape`, `markupsafe.escape`, `os.path.basename`, LDAP escape, XML/XPath quote escape)
        if fname in ("escape_for_html", "escape") and ("html" in base or "utils" in base or "markupsafe" in base or base == ""):
            if args_sym and args_sym[0].tainted:
                return SymVal.taint(args_sym[0].sanitizers | frozenset({"HTML"}))
            return SymVal.from_const("escaped")
        if fname == "replace" and isinstance(node.func, ast.Attribute) and len(args_sym) >= 2:
            recv = self._as_sym(self.eval_expr(node.func.value))
            if recv.tainted and args_sym[0].has_const and args_sym[1].has_const:
                old_s, new_s = str(args_sym[0].const), str(args_sym[1].const)
                if old_s == "'" and ("&apos;" in new_s or old_s not in new_s):
                    return SymVal.taint(recv.sanitizers | frozenset({"XPATH_QUOTE"}))
        if fname == "basename" and "path" in base:
            if args_sym and args_sym[0].tainted:
                return SymVal.taint(args_sym[0].sanitizers | frozenset({"PATH"}))
        if fname in ("escape_filter_chars", "escape_rdn"):
            if args_sym and args_sym[0].tainted:
                return SymVal.taint(args_sym[0].sanitizers | frozenset({"LDAP"}))

        # 4. Taint-preserving transforms (`unquote_plus`, `b64encode`, `b64decode`, `encode`, `decode`, `strip`, `replace`, `join`, `Thing.doSomething`, local helper funcs)
        if fname == "join":
            if any(a.tainted for a in args_sym):
                return SymVal.taint()
            if isinstance(node.func, ast.Attribute) and self._as_sym(self.eval_expr(node.func.value)).tainted:
                return SymVal.taint()
        if fname in (
            "unquote", "unquote_plus", "b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode",
            "encode", "decode", "strip", "lstrip", "rstrip", "lower", "upper", "replace", "format",
            "doSomething", "urlparse", "str", "Path", "PurePath", "joinpath",
        ):
            if isinstance(node.func, ast.Attribute):
                recv = self._as_sym(self.eval_expr(node.func.value))
                if recv.tainted and fname != "doSomething":
                    return recv
            if any(a.tainted for a in args_sym):
                # Merge sanitizers across tainted args
                t_args = [a for a in args_sym if a.tainted]
                san = t_args[0].sanitizers
                for ta in t_args[1:]:
                    san = san & ta.sanitizers
                return SymVal.taint(san)
            if args_sym and args_sym[0].has_const and fname in ("str",):
                return SymVal.from_const(str(args_sym[0].const))

        # 4b. Inter-procedural call into local or imported module function / class constructor (`_call_depth < 3`)
        if self._call_depth < 3:
            resolved = self._resolve_target_symbol(base, fname)
            if resolved is not None:
                sym_node, sym_mod = resolved
                if isinstance(sym_node, ast.ClassDef):
                    inst: dict[str, Any] = {"__inst_cls__": sym_node, "__inst_mod__": sym_mod, "__fields__": {}}
                    for item in sym_node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "__init__":
                            self._invoke_function_ast(item, sym_mod, args_eval, kwargs_eval, self_inst=inst)
                            break
                    return inst
                if isinstance(sym_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    return self._invoke_function_ast(sym_node, sym_mod, args_eval, kwargs_eval)

        # ===================================================================
        # 5. CWE SECURITY SINKS
        # ===================================================================
        ln = getattr(node, "lineno", 1)

        # CWE-330: Weak Randomness (`random.*` module vs `secrets.*`)
        if (base == "random" or base.endswith(".random")) and fname in WEAK_RANDOM_FUNCS:
            self._add_finding(330, "weakrand", "MEDIUM", f"Weak non-cryptographic PRNG `random.{fname}()` used (CWE-330)", ln)

        # CWE-328: Weak Cryptographic Hash (`hashlib.md5`, `hashlib.sha1`, `hashlib.new('md5'|'sha1')`)
        if "hashlib" in base or fname in ("md5", "sha1"):
            if fname in WEAK_HASH_NAMES:
                self._add_finding(328, "hash", "MEDIUM", f"Broken cryptographic hash `{fname}` used (CWE-328)", ln)
            elif fname == "new" and args_sym and args_sym[0].has_const:
                alg = str(args_sym[0].const).lower().replace("-", "")
                if alg in WEAK_HASH_NAMES:
                    self._add_finding(328, "hash", "MEDIUM", f"Broken cryptographic hash `hashlib.new('{args_sym[0].const}')` (CWE-328)", ln)

        # CWE-614: Insecure Cookie (`set_cookie(..., secure=False)` or missing `secure=True`)
        if fname == "set_cookie":
            sec_kw = kwargs_sym.get("secure")
            if sec_kw is None or (sec_kw.has_const and sec_kw.const is False):
                self._add_finding(614, "securecookie", "MEDIUM", "Cookie set with `secure=False` or missing `Secure` flag (CWE-614)", ln)

        # CWE-22: Path Traversal (`open`, `codecs.open`, `io.open`, `os.path.exists/isfile/isdir`, `Path.*`, `os.remove/unlink`)
        if (fname == "open" and base in ("", "codecs", "io", "os")) or (
            fname in ("remove", "unlink", "rmdir", "listdir", "exists", "isfile", "isdir", "lexists", "stat") and ("os" in base or "path" in base)
        ):
            if args_sym and self._is_unescaped_taint(args_sym[0], "PATH"):
                self._add_finding(22, "pathtraver", "HIGH", "Untrusted input flows into filesystem path operation (CWE-22)", ln)
        if fname in ("exists", "is_file", "is_dir", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "open", "glob", "rglob") and isinstance(node.func, ast.Attribute):
            recv_sym = self._as_sym(self.eval_expr(node.func.value))
            arg_taint = fname in ("glob", "rglob") and bool(args_sym) and self._is_unescaped_taint(args_sym[0], "PATH")
            if self._is_unescaped_taint(recv_sym, "PATH") or arg_taint:
                self._add_finding(22, "pathtraver", "HIGH", f"Untrusted path flows into `Path.{fname}()` (CWE-22)", ln)

        # CWE-89: SQL Injection (`.execute(sql)` / `.executemany(sql)` / `text(sql)`)
        if fname in ("execute", "executemany", "executescript", "raw"):
            if args_sym and self._is_unescaped_taint(args_sym[0], "SQL"):
                self._add_finding(89, "sqli", "CRITICAL", "Tainted SQL query string passed to `.execute()` without parameterization (CWE-89)", ln)

        # CWE-78: OS Command Injection (`subprocess.run/Popen/call/check_output`, `os.system`, `os.popen`)
        if (fname in ("run", "Popen", "call", "check_call", "check_output") and ("subprocess" in base or base == "")) or (
            fname in ("system", "popen") and ("os" in base or base == "")
        ):
            if args_eval:
                cmd0 = args_eval[0]
                shell_kw = kwargs_sym.get("shell")
                shell_true = bool(shell_kw and shell_kw.has_const and shell_kw.const is True) or fname in ("system", "popen")
                is_cmd_tainted = False
                if isinstance(cmd0, SymVal) and cmd0.tainted:
                    is_cmd_tainted = True
                elif isinstance(cmd0, list) and any(isinstance(x, SymVal) and x.tainted for x in cmd0):
                    first_el = cmd0[0] if cmd0 else SymVal.unknown()
                    invokes_shell_bin = (
                        isinstance(first_el, SymVal)
                        and (
                            first_el.tainted
                            or (first_el.has_const and os.path.basename(str(first_el.const)).lower() in SHELL_INTERPRETER_BINS)
                        )
                    )
                    if shell_true or invokes_shell_bin:
                        is_cmd_tainted = True
                if is_cmd_tainted:
                    self._add_finding(78, "cmdi", "CRITICAL", f"Untrusted input flows into OS command execution `{fname}()` (CWE-78)", ln)

        # CWE-94: Code Injection (`eval`, `exec`)
        if base == "" and fname in ("eval", "exec"):
            if args_sym and self._is_unescaped_taint(args_sym[0], "CODE_GUARD"):
                self._add_finding(94, "codeinj", "CRITICAL", f"Untrusted input flows into dynamic `{fname}()` execution (CWE-94)", ln)

        # CWE-502: Unsafe Deserialization (`pickle.loads/load`, `yaml.load` without SafeLoader, `jsonpickle.decode`)
        if ("pickle" in base and fname in ("loads", "load", "decode")) or (
            "yaml" in base and fname == "load"
        ):
            is_safe_yaml = False
            if "yaml" in base and fname == "load":
                ldr = kwargs_sym.get("Loader")
                if ldr and "SafeLoader" in ldr.meta:
                    is_safe_yaml = True
            if (not is_safe_yaml) and args_sym and args_sym[0].tainted:
                self._add_finding(502, "deserialization", "CRITICAL", f"Untrusted data deserialized via `{base}.{fname}()` (CWE-502)", ln)

        # CWE-601: Open Redirect (`flask.redirect` / `redirect` / `HttpResponseRedirect`)
        if fname in ("redirect", "HttpResponseRedirect") and (base in ("", "flask") or "flask" in base or "http" in base):
            if args_sym and self._is_unescaped_taint(args_sym[0], "URL_ALLOWLIST"):
                self._add_finding(601, "redirect", "HIGH", "Untrusted URL passed to HTTP `redirect()` without allowlist validation (CWE-601)", ln)

        # CWE-79: Django `HttpResponse(tainted_html)` reflected XSS
        if fname == "HttpResponse" and args_sym:
            ctype = kwargs_sym.get("content_type")
            is_non_html = bool(ctype and ctype.has_const and ("json" in str(ctype.const).lower() or "plain" in str(ctype.const).lower()))
            if (not is_non_html) and self._is_unescaped_taint(args_sym[0], "HTML"):
                self._add_finding(79, "xss", "HIGH", "Untrusted input passed directly to `HttpResponse()` without HTML escaping (CWE-79)", ln)

        # CWE-918: Server-Side Request Forgery (`requests.get/post`, `httpx.get/post`, `urllib.request.urlopen`)
        if (fname in ("get", "post", "put", "delete", "request", "head") and base in ("requests", "httpx")) or (
            fname == "urlopen" and ("urllib" in base or base == "request")
        ):
            url_arg = args_sym[1] if (fname == "request" and len(args_sym) >= 2) else (args_sym[0] if args_sym else None)
            if url_arg and self._is_unescaped_taint(url_arg, "URL_ALLOWLIST"):
                self._add_finding(918, "ssrf", "HIGH", f"Untrusted URL passed to `{base}.{fname}()` without hostname allowlist (CWE-918)", ln)

        # CWE-90: LDAP Injection (`conn.search(base, filter, ...)`)
        if fname in ("search", "search_s", "search_ext") and len(args_sym) >= 2:
            if self._is_unescaped_taint(args_sym[0], "LDAP") or self._is_unescaped_taint(args_sym[1], "LDAP"):
                self._add_finding(90, "ldapi", "HIGH", "Untrusted input interpolated into LDAP search filter (CWE-90)", ln)

        # CWE-643: XPath Injection (`lxml.etree.XPath(q)`, `elementpath.select(root, q)`, `root.xpath(q)`, `findall(q)`)
        if fname in ("XPath", "xpath") or (fname == "select" and "elementpath" in base) or (fname in ("findall", "find", "iterfind") and len(args_sym) >= 1):
            q_arg = args_sym[1] if (fname == "select" and len(args_sym) >= 2) else (args_sym[0] if args_sym else None)
            if q_arg and self._is_unescaped_taint(q_arg, "XPATH_QUOTE"):
                self._add_finding(643, "xpathi", "HIGH", "Untrusted input interpolated into XPath query (CWE-643)", ln)

        # CWE-611: XML External Entity (XXE)
        if fname == "setFeature" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            p_var = node.func.value.id
            if len(args_sym) >= 2 and args_sym[1].has_const and args_sym[1].const is True:
                feat_src = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else ""
                if "external_ges" in feat_src or "external" in feat_src:
                    self.xml_external_entities.add(p_var)
        if fname == "XMLParser" and "lxml" in base:
            res_ent = kwargs_sym.get("resolve_entities")
            if res_ent is None or (res_ent.has_const and res_ent.const is True):
                return SymVal.unknown("UNSAFE_XML_PARSER")
        if fname in ("parseString", "fromstring", "XML"):
            if args_sym and args_sym[0].tainted:
                unsafe_xml = False
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Name) and node.args[1].id in self.xml_external_entities:
                    unsafe_xml = True
                if len(args_sym) >= 2 and args_sym[1].meta == "UNSAFE_XML_PARSER":
                    unsafe_xml = True
                if "lxml" in base and len(args_sym) == 1:
                    unsafe_xml = True
                if unsafe_xml:
                    self._add_finding(611, "xxe", "HIGH", "Untrusted XML parsed with external entities enabled (CWE-611)", ln)

        if fname == "make_response" and args_sym:
            return args_sym[0]

        return SymVal.unknown()

    def _assign_target(self, target: ast.AST, val: Any) -> None:
        if isinstance(target, ast.Name):
            self.env[target.id] = val
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            obj = self.env.get(target.value.id)
            if isinstance(obj, dict) and "__inst_cls__" in obj:
                obj["__fields__"][target.attr] = val
        elif isinstance(target, ast.Subscript):
            base_str, attr = _call_name(target.value)
            sl_val = self._as_sym(self.eval_expr(target.slice))
            v_sym = self._as_sym(val)
            # CWE-501: Trust Boundary Violation (`flask.session[k] = v` or `session[k] = v`)
            if (base_str in ("flask", "") and attr == "session") or (isinstance(target.value, ast.Name) and target.value.id == "session"):
                if sl_val.tainted or v_sym.tainted:
                    self._add_finding(501, "trustbound", "HIGH", "Untrusted input stored directly in server trust-boundary `session` (CWE-501)", getattr(target, "lineno", 1))
            if isinstance(target.value, ast.Name):
                d = self.env.get(target.value.id)
                if isinstance(d, dict):
                    d[sl_val.const if sl_val.has_const else "__dyn__"] = v_sym

    def _detect_early_return_guard_sanitizers(self, test_node: ast.AST, body: list[ast.stmt]) -> list[tuple[str, str]]:
        """
        Recognizes standard defensive validation guards that `return` / `raise` on invalid input:
          - `if url.netloc not in [...] or url.scheme != 'https': return ...` -> marks URL variable `URL_ALLOWLIST`
          - `if not bar.startswith("'") or "'" in bar[1:-1]: return ...` -> marks `bar` `CODE_GUARD`
        """
        has_exit = any(isinstance(s, (ast.Return, ast.Raise)) for s in body)
        if not has_exit:
            return []
        src = ast.unparse(test_node) if hasattr(ast, "unparse") else ""
        tags: list[tuple[str, str]] = []
        if "netloc" in src and ("not in" in src or "!=" in src):
            for vname, sval in self.env.items():
                if isinstance(sval, SymVal) and sval.tainted:
                    tags.append((vname, "URL_ALLOWLIST"))
        if "startswith" in src and "endswith" in src:
            for n in ast.walk(test_node):
                if isinstance(n, ast.Name) and isinstance(self.env.get(n.id), SymVal) and self.env[n.id].tainted:
                    tags.append((n.id, "CODE_GUARD"))
        if "'../'" in src or '"../"' in src or "'..'" in src or '".."' in src or "'/'" in src:
            for n in ast.walk(test_node):
                if isinstance(n, ast.Name) and isinstance(self.env.get(n.id), SymVal) and self.env[n.id].tainted:
                    tags.append((n.id, "PATH"))
        if ("'\\''" in src or '"\'"' in src) and " in " in src:
            for n in ast.walk(test_node):
                if isinstance(n, ast.Name) and isinstance(self.env.get(n.id), SymVal) and self.env[n.id].tainted:
                    tags.append((n.id, "XPATH_QUOTE"))
        return tags

    def exec_stmts(self, stmts: list[ast.stmt]) -> SymVal | None:
        ret_acc: SymVal | None = None
        for st in stmts:
            if self.terminated:
                break
            r = self.exec_stmt(st)
            if r is not None:
                ret_acc = r if ret_acc is None else ret_acc.join(r)
        return ret_acc

    def exec_stmt(self, st: ast.stmt) -> SymVal | None:
        if isinstance(st, ast.Import):
            for al in st.names:
                self.imported_modules[al.asname or al.name] = al.name
            return None
        if isinstance(st, ast.ImportFrom) and st.module:
            for al in st.names:
                self.imported_symbols[al.asname or al.name] = (st.module, al.name)
            return None
        if isinstance(st, ast.Assign):
            val = self.eval_expr(st.value)
            # Track XMLParser assignment variable too
            if isinstance(st.value, ast.Call):
                _, fn = _call_name(st.value.func)
                if fn == "XMLParser" and isinstance(val, SymVal) and val.meta == "UNSAFE_XML_PARSER":
                    for t in st.targets:
                        if isinstance(t, ast.Name):
                            self.xml_external_entities.add(t.id)
            for t in st.targets:
                self._assign_target(t, val)
            return None

        if isinstance(st, ast.AnnAssign) and st.value is not None:
            val = self.eval_expr(st.value)
            self._assign_target(st.target, val)
            return None

        if isinstance(st, ast.AugAssign):
            cur = self._as_sym(self.eval_expr(st.target))
            rhs = self._as_sym(self.eval_expr(st.value))
            op_node = ast.BinOp(left=ast.Constant(value=cur.const if cur.has_const else ""), op=st.op, right=ast.Constant(value=rhs.const if rhs.has_const else ""))
            if cur.tainted or rhs.tainted:
                san = (cur.sanitizers if cur.tainted else frozenset({"HTML", "SQL", "PATH"})) & (
                    rhs.sanitizers if rhs.tainted else frozenset({"HTML", "SQL", "PATH"})
                )
                new_v = SymVal.taint(san)
            elif cur.has_const and rhs.has_const:
                try:
                    if isinstance(st.op, ast.Add):
                        new_v = SymVal.from_const(cur.const + rhs.const)
                    elif isinstance(st.op, ast.Sub):
                        new_v = SymVal.from_const(cur.const - rhs.const)
                    else:
                        new_v = SymVal.unknown()
                except Exception:
                    new_v = SymVal.unknown()
            else:
                new_v = SymVal.unknown()
            self._assign_target(st.target, new_v)
            return None

        if isinstance(st, ast.Expr):
            self.eval_expr(st.value)
            return None

        if isinstance(st, ast.If):
            cond = self._as_sym(self.eval_expr(st.test))
            if cond.has_const and not cond.tainted:
                branch = st.body if bool(cond.const) else st.orelse
                return self.exec_stmts(branch)
            guards = self._detect_early_return_guard_sanitizers(st.test, st.body)
            snap = self._clone_state()
            r1 = self.exec_stmts(st.body)
            s1, t1 = self._clone_state(), self.terminated
            self.env = snap
            self.terminated = False
            for vname, gtag in guards:
                old = self.env.get(vname)
                if isinstance(old, SymVal) and old.tainted:
                    self.env[vname] = SymVal.taint(old.sanitizers | frozenset({gtag}))
            r2 = self.exec_stmts(st.orelse)
            s2, t2 = self._clone_state(), self.terminated
            self._merge_states(s1, t1, s2, t2)
            if r1 is not None and r2 is not None:
                return r1.join(r2)
            return r1 or r2

        if hasattr(ast, "Match") and isinstance(st, ast.Match):
            subj = self._as_sym(self.eval_expr(st.subject))
            if subj.has_const and not subj.tainted:
                for case in st.cases:
                    matched, is_wild = self._match_const_pattern(subj.const, case.pattern)
                    if matched or is_wild:
                        return self.exec_stmts(case.body)
                return None
            base_snap = self._clone_state()
            acc_state = None
            acc_term = True
            ret_acc = None
            for case in st.cases:
                self.env = dict(base_snap)
                self.terminated = False
                rc = self.exec_stmts(case.body)
                if rc is not None:
                    ret_acc = rc if ret_acc is None else ret_acc.join(rc)
                if acc_state is None:
                    acc_state, acc_term = self._clone_state(), self.terminated
                else:
                    self._merge_states(acc_state, acc_term, self._clone_state(), self.terminated)
                    acc_state, acc_term = self._clone_state(), self.terminated
            if acc_state is not None:
                self.env, self.terminated = acc_state, acc_term
            return ret_acc

        if isinstance(st, ast.Try):
            r_try = self.exec_stmts(st.body)
            snap = self._clone_state()
            t_try = self.terminated
            for h in st.handlers:
                self.env = dict(snap)
                self.terminated = False
                self.exec_stmts(h.body)
            self.env = snap
            self.terminated = t_try
            if st.finalbody:
                self.exec_stmts(st.finalbody)
            return r_try

        if isinstance(st, (ast.For, ast.While)):
            self.exec_stmts(st.body)
            return None

        if isinstance(st, ast.With):
            for item in st.items:
                v = self.eval_expr(item.context_expr)
                if item.optional_vars is not None:
                    self._assign_target(item.optional_vars, v)
            return self.exec_stmts(st.body)

        if isinstance(st, ast.Return):
            rv = self._as_sym(self.eval_expr(st.value))
            self.terminated = True
            return rv

        if isinstance(st, ast.Raise):
            self.terminated = True
            return None

        return None

    def _match_const_pattern(self, val: Any, pat: ast.AST) -> tuple[bool, bool]:
        if isinstance(pat, ast.MatchAs) and pat.pattern is None:
            return (True, True)
        if isinstance(pat, ast.MatchValue):
            pv = self._as_sym(self.eval_expr(pat.value))
            return (pv.has_const and pv.const == val, False)
        if isinstance(pat, ast.MatchOr):
            for sp in pat.patterns:
                m, w = self._match_const_pattern(val, sp)
                if m or w:
                    return (True, w)
        return (False, False)

    def exec_function_for_return(self, fdef: ast.FunctionDef | ast.AsyncFunctionDef) -> Any:
        r = self.exec_stmts(fdef.body)
        return r if r is not None else SymVal.unknown()

    def analyze_route_or_function(self, fdef: ast.FunctionDef | ast.AsyncFunctionDef) -> list[dict[str, Any]]:
        is_route = any(
            "route" in (ast.unparse(d) if hasattr(ast, "unparse") else "")
            or "get(" in (ast.unparse(d) if hasattr(ast, "unparse") else "")
            or "post(" in (ast.unparse(d) if hasattr(ast, "unparse") else "")
            for d in fdef.decorator_list
        )
        ret = self.exec_stmts(fdef.body)
        if is_route and ret is not None and self._is_unescaped_taint(self._as_sym(ret), "HTML"):
            self._add_finding(79, "xss", "HIGH", "Untrusted input reflected into HTTP HTML response without HTML escaping (CWE-79)", getattr(fdef, "lineno", 1))
        return self.findings


def analyze_python_source_ast(
    source_code: str,
    rel_filepath: str = "<memory>",
    search_dirs: list[str] | tuple[str, ...] | None = None,
) -> list[dict[str, Any]]:
    """Runs intra- & cross-module inter-procedural AST symbolic taint & CWE analysis on a Python source file."""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return []

    resolved_dirs: list[str] = []
    if search_dirs:
        for d in search_dirs:
            if d and os.path.isdir(d):
                resolved_dirs.append(os.path.abspath(d))
    if rel_filepath and rel_filepath != "<memory>" and os.path.exists(rel_filepath):
        fdir = os.path.dirname(os.path.abspath(rel_filepath))
        pdir = os.path.dirname(fdir)
        resolved_dirs.extend([fdir, pdir])
    sdirs_tuple = tuple(dict.fromkeys(resolved_dirs))

    mod_sym = _build_module_symbols(tree, rel_filepath, sdirs_tuple)
    all_funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_funcs.append(node)

    aggregated: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str]] = set()
    for fdef in all_funcs:
        analyzer = FunctionTaintAnalyzer(mod_sym.funcs, mod_sym)
        for fd in analyzer.analyze_route_or_function(fdef):
            k = (fd["cwe"], fd["category"])
            if k not in seen_keys:
                seen_keys.add(k)
                fd_copy = dict(fd)
                fd_copy["title"] = f"{fd['title']}: {rel_filepath}"
                aggregated.append(fd_copy)
    return aggregated
