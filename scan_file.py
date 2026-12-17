import json
import os
import subprocess
import sys
from stage2_synthesis.ast_gate import ASTStaticGate


def scan_python_file(file_path: str) -> None:
    if not os.path.isfile(file_path):
        print(f"Error: File not found -> {file_path}")
        sys.exit(1)

    with open(file_path, "r", encoding="utf-8") as f:
        code = f.read()

    print(f"=== Scanning File: {file_path} ===\n")

    # 1. Raw Bandit Scan directly on the file
    print("--- [1] Raw Bandit Output ---")
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-f", "json", "-q", file_path],
        capture_output=True,
        text=True,
    )
    if proc.stdout.strip():
        data = json.loads(proc.stdout)
        results = data.get("results", [])
        if not results:
            print("No Bandit issues found.")
        for issue in results:
            print(
                f"Line {issue['line_number']} | {issue['test_id']} ({issue['test_name']}) | "
                f"Severity={issue['issue_severity']} | Confidence={issue['issue_confidence']} | "
                f"{issue['issue_text']}"
            )
    else:
        print("Bandit produced no JSON output.", proc.stderr.strip())

    # 2. SecCodeGen Stage II Static Gate (Bandit + Custom AST + UndefinedSymbolChecker)
    print("\n--- [2] Stage II ASTStaticGate Output ---")
    gate = ASTStaticGate()
    gate_res = gate.inspect(code=code, flagged_cwes=set(), cleaned_prompt="")
    print(f"Gate Passed: {gate_res['passed']}")
    if not gate_res["violations"]:
        print("No Static Gate violations found.")
    for v in gate_res["violations"]:
        print(
            f"Line {v.get('line', '-')} | {v.get('cwe_id', 'UNKNOWN')} | "
            f"Source={v.get('source', 'AST')} | {v.get('message', '')}"
        )


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: PYTHONPATH=. python3 scan_file.py <path_to_python_file.py>")
        sys.exit(1)
    scan_python_file(sys.argv[1])
