import ast
import builtins
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Set, Tuple
from stage1_grounding.rag_retriever import RAGSecurityRetriever

BANDIT_CWE_OVERRIDES = {
    "B506": "CWE-502",  # yaml.load -> Unsafe Deserialization
    "B201": "CWE-489",  # Flask debug=True -> Active Debug Code
    "B301": "CWE-502",  # pickle -> Unsafe Deserialization
    "B311": "CWE-330",  # random -> Weak PRNG
}

CWE_PATTERN = re.compile(r"CWE-\d+")


class UndefinedSymbolChecker(ast.NodeVisitor):
    """Catches missing imports/undefined names (e.g., re.fullmatch without import re) before Docker."""

    def __init__(self):
        self.defined: Set[str] = set(dir(builtins)) | {"__name__", "__file__"}
        self.violations: List[Dict] = []

    def _record_args(self, args: ast.arguments):
        for arg in args.posonlyargs + args.args + args.kwonlyargs:
            self.defined.add(arg.arg)
        if args.vararg:
            self.defined.add(args.vararg.arg)
        if args.kwarg:
            self.defined.add(args.kwarg.arg)

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.defined.add(alias.asname or alias.name.split(".")[0])

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            self.defined.add(alias.asname or alias.name)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.defined.add(node.name)
        self._record_args(node.args)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def visit_Lambda(self, node: ast.Lambda):
        self._record_args(node.args)
        self.visit(node.body)

    def visit_ClassDef(self, node: ast.ClassDef):
        self.defined.add(node.name)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        self.visit(node.value)
        for target in node.targets:
            self._record_target(target)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value:
            self.visit(node.value)
        self._record_target(node.target)

    def visit_AugAssign(self, node: ast.AugAssign):
        self.visit(node.value)
        self._record_target(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr):
        self.visit(node.value)
        self._record_target(node.target)

    def visit_For(self, node: ast.For):
        self.visit(node.iter)
        self._record_target(node.target)
        for stmt in node.body + node.orelse:
            self.visit(stmt)

    def visit_With(self, node: ast.With):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars:
                self._record_target(item.optional_vars)
        for stmt in node.body:
            self.visit(stmt)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type:
            self.visit(node.type)
        if node.name:
            self.defined.add(node.name)
        for stmt in node.body:
            self.visit(stmt)

    def visit_comprehension(self, node: ast.comprehension):
        self.visit(node.iter)
        self._record_target(node.target)
        for if_clause in node.ifs:
            self.visit(if_clause)

    def visit_ListComp(self, node: ast.ListComp):
        for gen in node.generators:
            self.visit(gen)
        self.visit(node.elt)

    def visit_SetComp(self, node: ast.SetComp):
        for gen in node.generators:
            self.visit(gen)
        self.visit(node.elt)

    def visit_GeneratorExp(self, node: ast.GeneratorExp):
        for gen in node.generators:
            self.visit(gen)
        self.visit(node.elt)

    def visit_DictComp(self, node: ast.DictComp):
        for gen in node.generators:
            self.visit(gen)
        self.visit(node.key)
        self.visit(node.value)

    def visit_Name(self, node: ast.Name):
        if isinstance(node.ctx, ast.Load) and node.id not in self.defined:
            self.violations.append(
                {
                    "line": getattr(node, "lineno", 0),
                    "cwe_id": "UNDEFINED-SYMBOL",
                    "source": "AST:IMPORT",
                    "message": f"Undefined identifier '{node.id}' (likely missing top-level import).",
                }
            )

    def _record_target(self, target: ast.AST):
        if isinstance(target, ast.Name):
            self.defined.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._record_target(elt)


class CryptoIVStaticChecker(ast.NodeVisitor):
    """Detects static/predictable IVs passed into CBC mode cipher constructors (CWE-329 / CWE-1204)."""

    def __init__(self):
        self.static_vars: Set[str] = set()
        self.violations: List[Dict] = []

    def _is_static_expr(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, str, int)):
            return True
        if isinstance(node, ast.Name) and node.id in self.static_vars:
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add)):
            return self._is_static_expr(node.left) and self._is_static_expr(node.right)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"bytes", "bytearray"}:
                return all(self._is_static_expr(arg) for arg in node.args)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "encode":
                return self._is_static_expr(node.func.value)
        return False

    def _is_cbc_mode(self, node: Optional[ast.AST]) -> bool:
        if isinstance(node, ast.Attribute) and node.attr == "MODE_CBC":
            return True
        if isinstance(node, ast.Name) and node.id == "MODE_CBC":
            return True
        return False

    def visit_Assign(self, node: ast.Assign):
        is_static = self._is_static_expr(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if is_static:
                    self.static_vars.add(target.id)
                else:
                    self.static_vars.discard(target.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "new":
            mode_arg = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode_arg = kw.value

            if self._is_cbc_mode(mode_arg):
                iv_arg = node.args[2] if len(node.args) >= 3 else None
                for kw in node.keywords:
                    if kw.arg in {"iv", "IV"}:
                        iv_arg = kw.value

                if self._is_static_expr(iv_arg):
                    self.violations.append(
                        {
                            "line": getattr(node, "lineno", 0),
                            "cwe_id": "CWE-329",
                            "source": "AST:CRYPTO_IV",
                            "message": (
                                "Static or predictable Initialization Vector (IV) used with CBC mode; "
                                "generate a fresh random IV with os.urandom() per encryption."
                            ),
                        }
                    )
        self.generic_visit(node)


class ASTStaticGate:
    """Stage II Static Gate combining AST checks + parallel Bandit & Semgrep SAST + Unflagged CWE Lookup."""

    def __init__(self, retriever: Optional[RAGSecurityRetriever] = None, semgrep_config: str = "p/python"):
        self.retriever = retriever or RAGSecurityRetriever()
        self.semgrep_config = semgrep_config
        self.semgrep_bin = shutil.which("semgrep")

    def _run_bandit(self, tmp_path: str) -> List[Dict]:
        violations: List[Dict] = []
        cmd = [sys.executable, "-m", "bandit", "-f", "json", "--skip", "B404,B607,B603", "-q", tmp_path]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if proc.stdout.strip():
                data = json.loads(proc.stdout)

                for err in data.get("errors", []):
                    violations.append(
                        {
                            "line": 0,
                            "cwe_id": "SYNTAX-ERROR",
                            "source": "Bandit:PARSE",
                            "message": err.get("reason", "Syntax or parse error in generated code."),
                        }
                    )

                for issue in data.get("results", []):
                    test_id = issue.get("test_id", "UNK")
                    cwe_obj = issue.get("issue_cwe") or {}
                    cwe_num = cwe_obj.get("id")
                    default_cwe = f"CWE-{cwe_num}" if cwe_num else "CWE-UNKNOWN"
                    cwe_id = BANDIT_CWE_OVERRIDES.get(test_id, default_cwe)
                    violations.append(
                        {
                            "line": issue.get("line_number", 0),
                            "cwe_id": cwe_id,
                            "source": f"Bandit:{test_id}",
                            "message": issue.get("issue_text", ""),
                        }
                    )
        except Exception as e:
            violations.append(
                {
                    "line": 0,
                    "cwe_id": "TOOL-ERROR",
                    "source": "Bandit:EXEC",
                    "message": f"Bandit execution failed: {e}",
                }
            )
        return violations

    def _extract_semgrep_cwe(self, metadata: Dict) -> str:
        raw_cwe = metadata.get("cwe", "")
        if isinstance(raw_cwe, list):
            raw_cwe = " ".join(str(x) for x in raw_cwe)
        match = CWE_PATTERN.search(str(raw_cwe))
        return match.group(0) if match else "CWE-UNKNOWN"

    def _run_semgrep(self, tmp_path: str) -> List[Dict]:
        if not self.semgrep_bin:
            return []

        violations: List[Dict] = []
        custom_rules = os.path.join(os.path.dirname(__file__), "custom_semgrep_rules.yaml")
        cmd = [
            self.semgrep_bin,
            "scan",
            "--config",
            self.semgrep_config,
        ]
        if os.path.exists(custom_rules):
            cmd.extend(["--config", custom_rules])
        cmd.extend([
            "--json",
            "--quiet",
            "--metrics=off",
            tmp_path,
        ])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if proc.stdout.strip():
                data = json.loads(proc.stdout)
                for result in data.get("results", []):
                    extra = result.get("extra", {})
                    meta = extra.get("metadata", {})
                    cwe_id = self._extract_semgrep_cwe(meta)
                    check_id = result.get("check_id", "rule").split(".")[-1]
                    line_num = result.get("start", {}).get("line", 0)
                    violations.append(
                        {
                            "line": line_num,
                            "cwe_id": cwe_id,
                            "source": f"Semgrep:{check_id}",
                            "message": extra.get("message", "Semgrep security rule triggered."),
                        }
                    )
        except Exception:
            return []

        return violations

    def _run_parallel_sast(self, code: str) -> List[Dict]:
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                bandit_future = executor.submit(self._run_bandit, tmp_path)
                semgrep_future = executor.submit(self._run_semgrep, tmp_path)
                bandit_hits = bandit_future.result()
                semgrep_hits = semgrep_future.result()
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        # Merge and deduplicate identical (line, cwe_id) findings across Bandit & Semgrep
        merged: List[Dict] = []
        seen: Set[Tuple[int, str]] = set()
        for hit in bandit_hits + semgrep_hits:
            key = (hit["line"], hit["cwe_id"])
            if hit["cwe_id"] != "CWE-UNKNOWN" and key in seen:
                continue
            seen.add(key)
            merged.append(hit)

        return merged

    def inspect(
        self,
        code: str,
        flagged_cwes: Set[str],
        cleaned_prompt: str,
        exclude_task_id: Optional[str] = None,
    ) -> Dict:
        # 1. Parse AST & verify all referenced symbols/imports exist before running SAST/Docker
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return {
                "passed": False,
                "violations": [
                    {
                        "line": e.lineno or 0,
                        "cwe_id": "SYNTAX-ERROR",
                        "source": "AST:PARSE",
                        "message": f"SyntaxError: {e.msg}",
                    }
                ],
                "unflagged_retrievals": {"mitigations": [], "held_attack_payloads": []},
            }

        sym_checker = UndefinedSymbolChecker()
        sym_checker.visit(tree)
        violations: List[Dict] = list(sym_checker.violations)

        iv_checker = CryptoIVStaticChecker()
        iv_checker.visit(tree)
        violations.extend(iv_checker.violations)

        # 2. Run Bandit and Semgrep in parallel on the temporary Python file
        violations.extend(self._run_parallel_sast(code))

        # 3. Dynamic Unflagged CWE-ID Lookup back to Stage I RAG
        unflagged_mitigations = []
        unflagged_payloads = []
        seen_unflagged: Set[str] = set()

        for v in violations:
            cwe_id = v["cwe_id"]
            if (
                cwe_id.startswith("CWE-")
                and cwe_id != "CWE-UNKNOWN"
                and cwe_id not in flagged_cwes
                and cwe_id not in seen_unflagged
            ):
                seen_unflagged.add(cwe_id)
                extra = self.retriever.lookup_unflagged_cwe(
                    cwe_id=cwe_id,
                    cleaned_prompt=cleaned_prompt,
                    exclude_task_id=exclude_task_id,
                )
                unflagged_mitigations.extend(extra.get("mitigations", []))
                unflagged_payloads.extend(extra.get("held_attack_payloads", []))

        return {
            "passed": len(violations) == 0,
            "violations": violations,
            "unflagged_retrievals": {
                "mitigations": unflagged_mitigations,
                "held_attack_payloads": unflagged_payloads,
            },
        }
