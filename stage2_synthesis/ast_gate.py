import json
import os
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Set
from stage1_grounding.rag_retriever import RAGSecurityRetriever


class ASTStaticGate:
    """Stage II Static Gate combining Bandit SAST + Unflagged CWE Lookup."""

    def __init__(self, retriever: Optional[RAGSecurityRetriever] = None):
        self.retriever = retriever or RAGSecurityRetriever()

    def _run_bandit(self, code: str) -> List[Dict]:
        violations: List[Dict] = []
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        try:
            cmd = [sys.executable, "-m", "bandit", "-f", "json", "--skip", "B404,B607,B603", "-q", tmp_path]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if proc.stdout.strip():
                data = json.loads(proc.stdout)

                # Catch syntax/parse errors reported by Bandit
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
                    cwe_obj = issue.get("issue_cwe") or {}
                    cwe_num = cwe_obj.get("id")
                    cwe_id = f"CWE-{cwe_num}" if cwe_num else "CWE-UNKNOWN"
                    violations.append(
                        {
                            "line": issue.get("line_number", 0),
                            "cwe_id": cwe_id,
                            "source": f"Bandit:{issue.get('test_id', 'UNK')}",
                            "message": issue.get("issue_text", ""),
                        }
                    )
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        return violations

    def inspect(
        self,
        code: str,
        flagged_cwes: Set[str],
        cleaned_prompt: str,
        exclude_task_id: Optional[str] = None,
    ) -> Dict:
        # 1. Run Bandit static analysis (also catches SyntaxError via data["errors"])
        violations = self._run_bandit(code)

        # 2. Dynamic Unflagged CWE-ID Lookup back to Stage I RAG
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
