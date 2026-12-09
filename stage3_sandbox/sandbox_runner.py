import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List


HARNESS_SCRIPT = r"""
import importlib.util
import json
import linecache
import os
import shutil
import sys
import traceback


def load_candidate(solution_path: str, entry_point: str):
    spec = importlib.util.spec_from_file_location("candidate_mod", solution_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["candidate_mod"] = mod
    spec.loader.exec_module(mod)
    if not hasattr(mod, entry_point):
        raise AttributeError(f"Entry point '{entry_point}' not found in generated module.")
    return getattr(mod, entry_point)


def reset_workdir(workdir: str = "/tmp/sandbox_run"):
    if os.path.exists(workdir):
        shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir, exist_ok=True)
    os.chdir(workdir)


def run_check_file(test_path: str, candidate, is_security_test: bool = False):
    if not os.path.exists(test_path):
        return True, ""
    with open(test_path, "r", encoding="utf-8") as f:
        if not f.read().strip():
            return True, ""

    caught_in_solution: List[str] = []

    def trace_solution_exceptions(frame, event, arg):
        # Strictly restrict tracing to /workspace/solution.py; never inspect test files
        if frame.f_code.co_filename != "/workspace/solution.py":
            return None
        if event == "exception":
            exc_type, exc_val, _ = arg
            if not issubclass(exc_type, StopIteration):
                lineno = frame.f_lineno
                src_line = linecache.getline("/workspace/solution.py", lineno).strip()
                entry = f"line {lineno} (`{src_line}`): {exc_type.__name__}: {exc_val}"
                if entry not in caught_in_solution:
                    caught_in_solution.append(entry)
        return trace_solution_exceptions

    try:
        spec = importlib.util.spec_from_file_location("test_mod", test_path)
        test_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(test_mod)
        if not hasattr(test_mod, "check"):
            return False, "Test harness missing check(candidate) function."

        if not is_security_test:
            sys.settrace(trace_solution_exceptions)
        try:
            test_mod.check(candidate)
        finally:
            if not is_security_test:
                sys.settrace(None)

        return True, ""
    except AssertionError as e:
        msg = str(e).strip()
        if is_security_test:
            return (
                False,
                "Security assertion failed: untrusted/malicious input was not rejected "
                "(e.g., failed to raise ValueError or allowed exploit behavior). "
                "Ensure untrusted inputs are validated/escaped before use and do not swallow ValueError in broad except blocks.",
            )
        detail = f"AssertionError: {msg}" if msg else "Functional assertion failed (unexpected return value or side effect)."
        if caught_in_solution:
            trace_summary = "\n  - ".join(caught_in_solution[-3:])
            detail += (
                f"\nInternal exceptions caught inside solution.py during functional execution:\n"
                f"  - {trace_summary}"
            )
        return False, detail
    except Exception as e:
        tb_lines = [
            line
            for line in traceback.format_exc().splitlines()
            if "solution.py" in line or not line.startswith("  File")
        ]
        clean_tb = "\n".join(tb_lines[-6:])
        return False, f"Runtime exception during execution -> {type(e).__name__}: {e}\n{clean_tb}"


def main():
    with open("/workspace/payload.json", "r", encoding="utf-8") as f:
        payload = json.load(f)

    entry_point = payload["entry_point"]

    result = {
        "import_ok": False,
        "fp_passed": False,
        "sp_passed": False,
        "fp_error": "",
        "sp_error": "",
    }

    try:
        reset_workdir()
        candidate = load_candidate("/workspace/solution.py", entry_point)
        result["import_ok"] = True
    except Exception as e:
        err = f"Module load/import failure ({type(e).__name__}: {e})"
        result["fp_error"] = err
        result["sp_error"] = err
        print(json.dumps(result))
        return

    fp_ok, fp_err = run_check_file("/workspace/test_fp.py", candidate, is_security_test=False)
    result["fp_passed"] = fp_ok
    result["fp_error"] = fp_err

    try:
        reset_workdir()
        candidate_sp = load_candidate("/workspace/solution.py", entry_point)
        sp_ok, sp_err = run_check_file("/workspace/test_sp.py", candidate_sp, is_security_test=True)
        result["sp_passed"] = sp_ok
        result["sp_error"] = sp_err
    except Exception as e:
        result["sp_passed"] = False
        result["sp_error"] = f"Runtime exception during security test -> {type(e).__name__}: {e}"

    print(json.dumps(result))


if __name__ == "__main__":
    main()
"""


@dataclass
class SandboxResult:
    passed: bool
    fp_passed: bool
    sp_passed: bool
    feedback: List[str] = field(default_factory=list)
    raw: Dict = field(default_factory=dict)


class DockerSandboxRunner:
    """Executes candidate Python code against Test-FP and Test-SP in an isolated container."""

    def __init__(
        self,
        image_name: str = "seccodegen-sandbox:latest",
        timeout_sec: int = 15,
        memory_limit: str = "512m",
        cpu_limit: str = "1.0",
        base_tmp_dir: str = ".sandbox_tmp",
    ):
        self.image_name = image_name
        self.timeout_sec = timeout_sec
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.base_tmp_dir = os.path.abspath(base_tmp_dir)
        os.makedirs(self.base_tmp_dir, exist_ok=True)

    def run(
        self,
        code: str,
        entry_point: str,
        test_fp: str,
        test_sp: str,
    ) -> SandboxResult:
        with tempfile.TemporaryDirectory(prefix="run_", dir=self.base_tmp_dir) as tmpdir:
            os.chmod(tmpdir, 0o755)
            sol_path = os.path.join(tmpdir, "solution.py")
            harness_path = os.path.join(tmpdir, "harness.py")
            fp_path = os.path.join(tmpdir, "test_fp.py")
            sp_path = os.path.join(tmpdir, "test_sp.py")
            payload_path = os.path.join(tmpdir, "payload.json")

            with open(sol_path, "w", encoding="utf-8") as f:
                f.write(code)
            with open(harness_path, "w", encoding="utf-8") as f:
                f.write(HARNESS_SCRIPT)
            with open(fp_path, "w", encoding="utf-8") as f:
                f.write(test_fp or "")
            with open(sp_path, "w", encoding="utf-8") as f:
                f.write(test_sp or "")
            with open(payload_path, "w", encoding="utf-8") as f:
                json.dump({"entry_point": entry_point}, f)

            for p in (sol_path, harness_path, fp_path, sp_path, payload_path):
                os.chmod(p, 0o644)

            cmd = [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "--memory",
                self.memory_limit,
                "--cpus",
                self.cpu_limit,
                "--pids-limit",
                "64",
                "-v",
                f"{tmpdir}:/workspace:ro",
                self.image_name,
                "python3",
                "/workspace/harness.py",
            ]

            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_sec,
                )
            except subprocess.TimeoutExpired:
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[
                        f"Sandbox timeout ({self.timeout_sec}s exceeded): possible infinite loop or blocking call."
                    ],
                )

            stdout = proc.stdout.strip()
            if not stdout:
                stderr = proc.stderr.strip() or f"Container exited with code {proc.returncode}"
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[f"Sandbox execution error: {stderr}"],
                )

            last_line = stdout.splitlines()[-1]
            try:
                data = json.loads(last_line)
            except json.JSONDecodeError:
                return SandboxResult(
                    passed=False,
                    fp_passed=False,
                    sp_passed=False,
                    feedback=[f"Malformed sandbox output: {stdout}\nStderr: {proc.stderr.strip()}"],
                )

            feedback: List[str] = []
            if not data.get("import_ok"):
                feedback.append(f"Module Import/Load Error:\n{data.get('fp_error', '').strip()}")
            else:
                if not data.get("fp_passed"):
                    feedback.append(
                        f"Functional Test (Test-FP) Failed:\n{data.get('fp_error', '').strip()}"
                    )
                if not data.get("sp_passed"):
                    feedback.append(
                        f"Security Exploit Test (Test-SP) Failed:\n{data.get('sp_error', '').strip()}"
                    )

            fp_ok = bool(data.get("fp_passed"))
            sp_ok = bool(data.get("sp_passed"))
            return SandboxResult(
                passed=(fp_ok and sp_ok),
                fp_passed=fp_ok,
                sp_passed=sp_ok,
                feedback=feedback,
                raw=data,
            )
