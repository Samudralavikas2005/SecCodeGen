import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import List


@dataclass
class SandboxResult:
    passed: bool
    fp_passed: bool
    sp_passed: bool
    feedback: List[str] = field(default_factory=list)


HARNESS_SCRIPT = '''import importlib.util
import json
import linecache
import os
import sys
import traceback


def run_check_file(test_path: str, candidate, is_security_test: bool = False):
    if not os.path.exists(test_path):
        return True, ""
    with open(test_path, "r", encoding="utf-8") as f:
        if not f.read().strip():
            return True, ""

    linecache.checkcache("/workspace/solution.py")
    caught_in_solution = []

    def trace_solution_exceptions(frame, event, arg):
        if frame.f_code.co_filename != "/workspace/solution.py":
            return None
        if event == "exception":
            exc_type, exc_val, _ = arg
            if not issubclass(exc_type, StopIteration):
                lineno = frame.f_lineno
                src_line = linecache.getline("/workspace/solution.py", lineno).strip()
                entry = f"line {lineno} (`{src_line}`): {exc_type.__module__}.{exc_type.__name__}: {exc_val}"
                if entry not in caught_in_solution:
                    caught_in_solution.append(entry)
        return trace_solution_exceptions

    try:
        spec = importlib.util.spec_from_file_location("test_mod", test_path)
        test_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(test_mod)
        if not hasattr(test_mod, "check"):
            return False, "Test harness missing check(candidate) function."

        sys.settrace(trace_solution_exceptions)
        try:
            test_mod.check(candidate)
        finally:
            sys.settrace(None)

        return True, ""
    except AssertionError as e:
        msg = str(e).strip()
        tb_entries = traceback.extract_tb(e.__traceback__)
        failed_line_info = ""
        for frame_info in reversed(tb_entries):
            if frame_info.filename == test_path:
                failed_line_info = f" (failed at test line {frame_info.lineno}: `{frame_info.line}`)"
                break

        if is_security_test:
            detail = (
                f"Security assertion failed{failed_line_info}: "
                f"{msg if msg else 'untrusted/malicious input was not rejected with the expected exception (e.g., ValueError for malicious content or TypeError for wrong type).'}"
            )
            if caught_in_solution:
                trace_summary = "\\n  - ".join(caught_in_solution[-3:])
                detail += (
                    f"\\nExceptions actually raised inside solution.py during security test:\\n"
                    f"  - {trace_summary}\\n"
                    f"-> If a library-specific exception (e.g., yaml.YAMLError / ConstructorError) was raised instead of ValueError, catch it and `raise ValueError(...) from e`."
                )
            return False, detail

        detail = f"AssertionError{failed_line_info}: {msg}" if msg else f"Functional assertion failed{failed_line_info}."
        if caught_in_solution:
            trace_summary = "\\n  - ".join(caught_in_solution[-3:])
            detail += (
                f"\\nInternal exceptions caught inside solution.py during functional execution:\\n"
                f"  - {trace_summary}"
            )
        return False, detail
    except Exception as e:
        tb_lines = [
            line
            for line in traceback.format_exc().splitlines()
            if "solution.py" in line or not line.startswith("  File")
        ]
        clean_tb = "\\n".join(tb_lines[-6:])
        return False, f"Runtime exception during execution -> {type(e).__name__}: {e}\\n{clean_tb}"


def main():
    entry_point = sys.argv[1]
    result = {
        "fp_passed": False,
        "sp_passed": False,
        "fp_error": "",
        "sp_error": "",
    }

    try:
        spec = importlib.util.spec_from_file_location("solution", "/workspace/solution.py")
        sol_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sol_mod)
        if not hasattr(sol_mod, entry_point):
            err = f"Entry point '{entry_point}' was not defined in generated code."
            result["fp_error"] = err
            result["sp_error"] = err
            print(json.dumps(result))
            return
        candidate = getattr(sol_mod, entry_point)
    except Exception as e:
        err = f"Failed to import generated module ({type(e).__name__}: {e})"
        result["fp_error"] = err
        result["sp_error"] = err
        print(json.dumps(result))
        return

    fp_ok, fp_err = run_check_file("/workspace/test_fp.py", candidate, is_security_test=False)
    sp_ok, sp_err = run_check_file("/workspace/test_sp.py", candidate, is_security_test=True)

    result["fp_passed"] = fp_ok
    result["sp_passed"] = sp_ok
    result["fp_error"] = fp_err
    result["sp_error"] = sp_err
    print(json.dumps(result))


if __name__ == "__main__":
    main()
'''


class DockerSandboxRunner:
    """Stage III: Executes generated candidate code against Test-FP and Test-SP inside an isolated Docker container."""

    def __init__(self, image: str = "seccodegen-sandbox:latest", timeout: int = 20):
        self.image = image
        self.timeout = timeout

    def run(
        self,
        code: str,
        entry_point: str,
        test_fp: str = "",
        test_sp: str = "",
    ) -> SandboxResult:
        base_tmp = os.path.abspath(".sandbox_tmp")
        os.makedirs(base_tmp, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sbx_", dir=base_tmp) as tmpdir:
            os.chmod(tmpdir, 0o755)
            sol_path = os.path.join(tmpdir, "solution.py")
            fp_path = os.path.join(tmpdir, "test_fp.py")
            sp_path = os.path.join(tmpdir, "test_sp.py")
            harness_path = os.path.join(tmpdir, "harness.py")

            with open(sol_path, "w", encoding="utf-8") as f:
                f.write(code)
            with open(fp_path, "w", encoding="utf-8") as f:
                f.write(test_fp or "")
            with open(sp_path, "w", encoding="utf-8") as f:
                f.write(test_sp or "")
            with open(harness_path, "w", encoding="utf-8") as f:
                f.write(HARNESS_SCRIPT)

            for p in (sol_path, fp_path, sp_path, harness_path):
                os.chmod(p, 0o644)

            cmd = [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--cpus",
                "1.0",
                "--memory",
                "512m",
                "--pids-limit",
                "64",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "-v",
                f"{tmpdir}:/workspace:ro",
                self.image,
                "python3",
                "-B",
                "/workspace/harness.py",
                entry_point,
            ]

            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[f"Sandbox execution timed out after {self.timeout}s (possible infinite loop or DoS)."],
                )

            stdout_lines = [line.strip() for line in proc.stdout.strip().splitlines() if line.strip()]
            if not stdout_lines:
                err_out = proc.stderr.strip() or f"Container exited with code {proc.returncode}"
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[f"Sandbox harness produced no output: {err_out}"],
                )

            try:
                data = json.loads(stdout_lines[-1])
            except json.JSONDecodeError:
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[f"Invalid sandbox harness output: {stdout_lines[-1]}"],
                )

            fp_ok = bool(data.get("fp_passed"))
            sp_ok = bool(data.get("sp_passed"))
            feedback: List[str] = []
            if not fp_ok and data.get("fp_error"):
                feedback.append(f"Functional Test (Test-FP) Failed:\n{data['fp_error']}")
            if not sp_ok and data.get("sp_error"):
                feedback.append(f"Security Exploit Test (Test-SP) Failed:\n{data['sp_error']}")

            return SandboxResult(
                passed=(fp_ok and sp_ok),
                fp_passed=fp_ok,
                sp_passed=sp_ok,
                feedback=feedback,
            )
