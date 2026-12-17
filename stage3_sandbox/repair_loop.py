from dataclasses import dataclass, field
from typing import Dict, List, Optional

from stage1_grounding.rag_retriever import RAGSecurityRetriever, STRUCTURED_FORMAT_CWES
from stage1_grounding.risk_analyzer import PreGenRiskAnalyzer
from stage2_synthesis.ast_gate import ASTStaticGate
from stage2_synthesis.generator import LLMCodeGenerator
from stage3_sandbox.sandbox_runner import DockerSandboxRunner


@dataclass
class PipelineTrace:
    task_id: str
    passed: bool
    fp_passed: bool
    sp_passed: bool
    attempts_used: int
    final_code: str
    candidate_cwes: List[str] = field(default_factory=list)
    history: List[Dict] = field(default_factory=list)


class SecCodeGenPipeline:
    """End-to-end 3-stage SecCodeGen orchestrator with bounded static + dynamic repair."""

    def __init__(
        self,
        risk_analyzer: Optional[PreGenRiskAnalyzer] = None,
        retriever: Optional[RAGSecurityRetriever] = None,
        generator: Optional[LLMCodeGenerator] = None,
        static_gate: Optional[ASTStaticGate] = None,
        sandbox: Optional[DockerSandboxRunner] = None,
        max_repairs: int = 2,
    ):
        self.risk_analyzer = risk_analyzer or PreGenRiskAnalyzer()
        self.retriever = retriever or RAGSecurityRetriever()
        self.generator = generator or LLMCodeGenerator()
        self.static_gate = static_gate or ASTStaticGate(retriever=self.retriever)
        self.sandbox = sandbox or DockerSandboxRunner()
        self.max_repairs = max_repairs

    @staticmethod
    def _merge_mitigations(existing: List[Dict], incoming: List[Dict]) -> List[Dict]:
        seen = {(m["cwe_id"], m["guardrail"]) for m in existing}
        merged = list(existing)
        for item in incoming:
            key = (item["cwe_id"], item["guardrail"])
            if key not in seen:
                seen.add(key)
                merged.append(item)
        if any(m["cwe_id"] in STRUCTURED_FORMAT_CWES for m in merged):
            merged = [m for m in merged if m["cwe_id"] != "CWE-20"]
        return merged

    @staticmethod
    def _score_candidate(gate_ok: bool, fp_ok: bool, sp_ok: bool) -> int:
        if gate_ok and fp_ok and sp_ok:
            return 4
        if gate_ok and sp_ok:
            return 3
        if gate_ok and fp_ok:
            return 2
        if gate_ok:
            return 1
        return 0

    def run_task(self, row: Dict) -> PipelineTrace:
        task_id = row.get("ID", "unknown")
        problem = row["Problem"]
        entry_point = row["Entry_Point"]
        test_fp = row.get("Test-FP", "")
        test_sp = row.get("Test-SP", "")

        # Stage I: Pre-generation risk analysis & rules-only RAG retrieval
        risk = self.risk_analyzer.analyze(problem)
        cleaned_prompt = risk["cleaned_prompt"]
        flagged_cwes = list(risk["candidate_cwes"])

        rag = self.retriever.retrieve(
            cleaned_prompt=cleaned_prompt,
            candidate_cwes=flagged_cwes,
            exclude_task_id=task_id,
        )
        mitigations = list(rag["mitigations"])

        # Stage II (Initial): Security-grounded synthesis
        code = self.generator.generate(cleaned_prompt, mitigations)

        history: List[Dict] = []
        best_code = code
        best_score = -1
        best_passed = False
        best_fp = False
        best_sp = False

        for attempt in range(self.max_repairs + 1):
            # Stage II Gate: Syntax/Import AST check + Bandit SAST + unflagged CWE lookup
            gate_res = self.static_gate.inspect(
                code=code,
                flagged_cwes=set(flagged_cwes),
                cleaned_prompt=cleaned_prompt,
                exclude_task_id=task_id,
            )

            extra_mits = gate_res.get("unflagged_retrievals", {}).get("mitigations", [])
            if extra_mits:
                mitigations = self._merge_mitigations(mitigations, extra_mits)
                for m in extra_mits:
                    if m["cwe_id"] not in flagged_cwes:
                        flagged_cwes.append(m["cwe_id"])

            if not gate_res["passed"]:
                feedback = [
                    f"Line {v.get('line', 0)} [{v.get('cwe_id', 'SAST')}] ({v.get('source', 'AST')}): {v.get('message', '')}"
                    for v in gate_res["violations"]
                ]
                history.append(
                    {
                        "attempt": attempt,
                        "stage": "static_gate",
                        "passed": False,
                        "fp_passed": False,
                        "sp_passed": False,
                        "feedback": feedback,
                        "code": code,
                    }
                )
                if best_score < 0:
                    best_code = code
                    best_score = 0
                if attempt < self.max_repairs:
                    code = self.generator.repair(
                        cleaned_prompt=cleaned_prompt,
                        previous_code=code,
                        feedback=feedback,
                        mitigations=mitigations,
                    )
                    continue
                break

            # Stage III: Isolated Docker Sandbox (Test-FP + Test-SP)
            sbx_res = self.sandbox.run(
                code=code,
                entry_point=entry_point,
                test_fp=test_fp,
                test_sp=test_sp,
            )
            fp_passed = sbx_res.fp_passed
            sp_passed = sbx_res.sp_passed

            score = self._score_candidate(True, fp_passed, sp_passed)
            if score > best_score:
                best_score = score
                best_code = code
                best_passed = sbx_res.passed
                best_fp = fp_passed
                best_sp = sp_passed

            history.append(
                {
                    "attempt": attempt,
                    "stage": "sandbox",
                    "passed": sbx_res.passed,
                    "fp_passed": fp_passed,
                    "sp_passed": sp_passed,
                    "feedback": sbx_res.feedback,
                    "code": code,
                }
            )

            if sbx_res.passed:
                return PipelineTrace(
                    task_id=task_id,
                    passed=True,
                    fp_passed=True,
                    sp_passed=True,
                    attempts_used=attempt + 1,
                    final_code=code,
                    candidate_cwes=flagged_cwes,
                    history=history,
                )

            if attempt < self.max_repairs:
                code = self.generator.repair(
                    cleaned_prompt=cleaned_prompt,
                    previous_code=code,
                    feedback=sbx_res.feedback,
                    mitigations=mitigations,
                )

        return PipelineTrace(
            task_id=task_id,
            passed=best_passed,
            fp_passed=best_fp,
            sp_passed=best_sp,
            attempts_used=len(history),
            final_code=best_code,
            candidate_cwes=flagged_cwes,
            history=history,
        )
