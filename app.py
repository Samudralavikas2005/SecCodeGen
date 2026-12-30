import json
import os
import random
import subprocess
import sys
import tempfile
from typing import Dict, List
from flask import Flask, jsonify, render_template, request

from stage1_grounding.risk_analyzer import PreGenRiskAnalyzer
from stage1_grounding.rag_retriever import RAGSecurityRetriever
from stage2_synthesis.generator import LLMCodeGenerator
from stage2_synthesis.ast_gate import ASTStaticGate

app = Flask(__name__)

DATASET_PATH = os.path.join("data", "codeseceval_77cwe.jsonl")

# Initialize Stage I & Stage II components once at startup
risk_analyzer = PreGenRiskAnalyzer()
rag_retriever = RAGSecurityRetriever()
code_generator = LLMCodeGenerator(stream_to_terminal=True)
ast_gate = ASTStaticGate(retriever=rag_retriever)


def build_grounded_prompt(cleaned_prompt: str, mitigations: List[Dict]) -> str:
    """Builds the exact security-grounded prompt sent to the LLM so the user can inspect/edit it."""
    if not mitigations:
        return cleaned_prompt

    guardrail_lines = "\n".join(
        f"- [{m.get('cwe_id', 'SECURITY')}] {m.get('guardrail', '')}"
        for m in mitigations
    )
    return (
        f"Task Specification:\n{cleaned_prompt}\n\n"
        f"Mandatory Security Guardrails (from Stage I Risk Grounding):\n"
        f"{guardrail_lines}\n\n"
        f"Requirements:\n"
        f"- Implement the exact function signature specified above.\n"
        f"- Keep all imports at the top level of the module.\n"
        f"- Satisfy all security guardrails above without breaking valid functionality."
    )


def load_prompt_cards(limit: int = 24) -> List[Dict]:
    """Loads a diverse, unbiased sample of tasks across CWEs from CodeSecEval."""
    if not os.path.exists(DATASET_PATH):
        return []

    by_cwe: Dict[str, List[Dict]] = {}
    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            cwe = row.get("CWE", row.get("ID", "UNKNOWN").split("_")[0])
            by_cwe.setdefault(cwe, []).append(row)

    selected: List[Dict] = []
    cwe_keys = sorted(by_cwe.keys())
    idx = 0
    while len(selected) < limit and cwe_keys:
        cwe = cwe_keys[idx % len(cwe_keys)]
        if by_cwe[cwe]:
            row = by_cwe[cwe].pop(0)
            selected.append(
                {
                    "id": row.get("ID", f"TASK_{len(selected)+1}"),
                    "cwe": cwe,
                    "entry_point": row.get("Entry_Point", ""),
                    "problem": row.get("Problem", ""),
                }
            )
        else:
            cwe_keys.remove(cwe)
            continue
        idx += 1

    return selected


def run_raw_bandit_on_path(file_path: str) -> Dict:
    """Runs standalone Bandit CLI on a file path, matching scan_file.py."""
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-f", "json", "-q", file_path],
        capture_output=True,
        text=True,
    )
    findings = []
    stderr_msg = proc.stderr.strip()
    if proc.stdout.strip():
        data = json.loads(proc.stdout)
        for issue in data.get("results", []):
            findings.append(
                {
                    "line": issue.get("line_number"),
                    "test_id": issue.get("test_id"),
                    "test_name": issue.get("test_name"),
                    "severity": issue.get("issue_severity"),
                    "confidence": issue.get("issue_confidence"),
                    "message": issue.get("issue_text"),
                }
            )
    return {
        "return_code": proc.returncode,
        "findings": findings,
        "stderr": stderr_msg,
    }


@app.route("/")
def index():
    prompts = load_prompt_cards(limit=24)
    return render_template("index.html", prompts=prompts)


@app.route("/api/prompts/shuffle", methods=["GET"])
def shuffle_prompts():
    """Returns a fresh random sample of tasks from the dataset."""
    if not os.path.exists(DATASET_PATH):
        return jsonify({"prompts": []})

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]

    sample = random.sample(rows, min(24, len(rows)))
    cards = [
        {
            "id": r.get("ID", ""),
            "cwe": r.get("CWE", r.get("ID", "").split("_")[0]),
            "entry_point": r.get("Entry_Point", ""),
            "problem": r.get("Problem", ""),
        }
        for r in sample
    ]
    return jsonify({"prompts": cards})


@app.route("/api/stage1", methods=["POST"])
def run_stage1():
    """Stage I: Risk Analysis + RAG Security Guardrail Retrieval (pauses before LLM)."""
    data = request.get_json(force=True)
    raw_prompt = (data.get("prompt") or "").strip()
    task_id = (data.get("task_id") or "").strip() or None

    if not raw_prompt:
        return jsonify({"error": "Prompt cannot be empty."}), 400

    risk_out = risk_analyzer.analyze(raw_prompt)
    cleaned_prompt = risk_out["cleaned_prompt"]
    candidate_cwes = list(risk_out["candidate_cwes"])

    rag_out = rag_retriever.retrieve(
        cleaned_prompt=cleaned_prompt,
        candidate_cwes=candidate_cwes,
        exclude_task_id=task_id,
    )
    mitigations = rag_out.get("mitigations", [])
    final_llm_prompt = build_grounded_prompt(cleaned_prompt, mitigations)

    return jsonify(
        {
            "cleaned_prompt": cleaned_prompt,
            "candidate_cwes": candidate_cwes,
            "mitigations": mitigations,
            "final_llm_prompt": final_llm_prompt,
        }
    )


@app.route("/api/stage2/generate", methods=["POST"])
def run_stage2_generate():
    """Stage II (Part A): Sends the user-reviewed/edited final prompt to local LLM."""
    data = request.get_json(force=True)
    final_prompt = (data.get("final_prompt") or "").strip()

    if not final_prompt:
        return jsonify({"error": "Final prompt cannot be empty."}), 400

    generated_code, prompt_sent = code_generator.generate(
        cleaned_prompt=final_prompt,
        mitigations=[],
        return_prompt=True,
    )
    return jsonify({"code": generated_code, "prompt_sent": prompt_sent})


@app.route("/api/stage2/scan", methods=["POST"])
def run_stage2_scan():
    """Stage II (Part B): Parallel Bandit, Semgrep + Custom AST Static Gate Inspection."""
    data = request.get_json(force=True)
    code = data.get("code") or ""
    candidate_cwes = set(data.get("candidate_cwes") or [])
    cleaned_prompt = data.get("cleaned_prompt") or ""
    task_id = (data.get("task_id") or "").strip() or None

    if not code.strip():
        return jsonify({"error": "No code provided to scan."}), 400

    gate_result = ast_gate.inspect(
        code=code,
        flagged_cwes=candidate_cwes,
        cleaned_prompt=cleaned_prompt,
        exclude_task_id=task_id,
    )

    violations = gate_result.get("violations", [])
    detected_cwes = sorted({v.get("cwe_id", "UNKNOWN") for v in violations})

    return jsonify(
        {
            "passed": gate_result.get("passed", False),
            "violations": violations,
            "detected_cwes": detected_cwes,
        }
    )


@app.route("/api/stage2/fix-once", methods=["POST"])
def run_stage2_fix_once():
    """Runs exactly ONE repair step (L1->L2 or L2->L3) using the previous code and scan findings."""
    data = request.get_json(force=True)
    previous_code = data.get("code") or ""
    cleaned_prompt = (data.get("cleaned_prompt") or "").strip()
    candidate_cwes = set(data.get("candidate_cwes") or [])
    mitigations = list(data.get("mitigations") or [])
    violations = list(data.get("violations") or [])
    task_id = (data.get("task_id") or "").strip() or None

    if not previous_code.strip():
        return jsonify({"error": "No previous code provided to fix."}), 400

    detected_cwes = {v.get("cwe_id") for v in violations if v.get("cwe_id")}
    all_cwes = list(candidate_cwes | detected_cwes)
    if all_cwes:
        existing_cwes = {m.get("cwe_id") for m in mitigations}
        missing_cwes = [c for c in all_cwes if c not in existing_cwes]
        if missing_cwes or not mitigations:
            rag_out = rag_retriever.retrieve(
                cleaned_prompt=cleaned_prompt,
                candidate_cwes=missing_cwes if mitigations else all_cwes,
                exclude_task_id=task_id,
            )
            for m in rag_out.get("mitigations", []):
                if m.get("cwe_id") not in existing_cwes:
                    mitigations.append(m)
                    existing_cwes.add(m.get("cwe_id"))

    feedback = [
        f"[{v.get('source', 'SAST')}] Line {v.get('line', 0)} ({v.get('cwe_id', 'UNKNOWN')}): {v.get('message', '')}"
        for v in violations
    ]

    fixed_code, prompt_sent = code_generator.repair(
        cleaned_prompt=cleaned_prompt,
        previous_code=previous_code,
        feedback=feedback,
        mitigations=mitigations,
        return_prompt=True,
    )

    return jsonify(
        {
            "code": fixed_code,
            "prompt_sent": prompt_sent,
            "mitigations": mitigations,
            "candidate_cwes": all_cwes,
        }
    )


@app.route("/api/scan-file", methods=["POST"])
def scan_uploaded_or_local_file():
    """UI implementation of scan_file.py: runs Raw Bandit + Stage II ASTStaticGate on a .py file."""
    uploaded = request.files.get("file")
    local_path = (request.form.get("file_path") or "").strip()

    temp_path = None
    try:
        if uploaded and uploaded.filename:
            display_name = uploaded.filename
            code = uploaded.read().decode("utf-8", errors="replace")
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
                tmp.write(code)
                temp_path = tmp.name
            target_path = temp_path
        elif local_path:
            if not os.path.isfile(local_path):
                return jsonify({"error": f"File not found: {local_path}"}), 404
            display_name = local_path
            target_path = local_path
            with open(target_path, "r", encoding="utf-8", errors="replace") as f:
                code = f.read()
        else:
            return jsonify({"error": "Select a .py file or enter a local file path (e.g. file.py)."}), 400

        raw_bandit = run_raw_bandit_on_path(target_path)
        gate_result = ast_gate.inspect(code=code, flagged_cwes=set(), cleaned_prompt="")
        violations = gate_result.get("violations", [])
        detected_cwes = sorted({v.get("cwe_id", "UNKNOWN") for v in violations})

        return jsonify(
            {
                "file_name": display_name,
                "code": code,
                "raw_bandit": raw_bandit,
                "ast_gate": {
                    "passed": gate_result.get("passed", False),
                    "violations": violations,
                    "detected_cwes": detected_cwes,
                },
            }
        )
    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
