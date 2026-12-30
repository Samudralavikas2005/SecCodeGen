import re
from typing import Dict, List
from openai import OpenAI


class LLMCodeGenerator:
    """
    Stage II: Security-grounded code generator and bounded repair engine.
    Uses an OpenAI-compatible client (works seamlessly with local Ollama or vLLM).
    """

    SYSTEM_PROMPT = (
        "You are a senior Python security engineer. Output ONLY executable Python code "
        "with no explanations or markdown commentary. Keep all imports at the top level "
        "of the module, preserve the exact function name and signature from the prompt, "
        "and do not alias imported modules."
    )

    KNOWN_MODULES = {
        "yaml", "json", "re", "os", "sys", "sqlite3", "subprocess",
        "hashlib", "secrets", "pickle", "xml", "urllib", "pathlib",
        "datetime", "base64", "hmac", "ssl", "tempfile", "shutil", "ast", "math",
    }

    def __init__(
        self,
        model_name: str = "qwen2.5-coder:7b",
        base_url: str = "http://localhost:11434/v1",
        api_key: str = "ollama",
        timeout: float | None = 1800.0,
        max_tokens: int = 512,
        stream_to_terminal: bool = True,
    ):
        self.model_name = model_name
        self.max_tokens = max_tokens
        self.stream_to_terminal = stream_to_terminal
        self.client = OpenAI(base_url=base_url, api_key=api_key, timeout=timeout)

    def _stream_completion(
        self,
        messages: List[Dict],
        temperature: float = 0.0,
        stream_output: bool | None = None,
        assistant_prefix: str = "",
    ) -> str:
        should_stream = self.stream_to_terminal if stream_output is None else stream_output
        prefilled_messages = messages + [
            {"role": "assistant", "content": f"```python\n{assistant_prefix}"}
        ]
        stream = self.client.chat.completions.create(
            model=self.model_name,
            messages=prefilled_messages,
            temperature=temperature,
            max_tokens=self.max_tokens,
            stop=["</s>", "\n```"],
            stream=True,
        )
        if should_stream and assistant_prefix:
            print(assistant_prefix, end="", flush=True)

        chunks: List[str] = []
        for chunk in stream:
            delta = chunk.choices[0].delta.content or ""
            if delta:
                chunks.append(delta)
                if should_stream:
                    print(delta, end="", flush=True)
        if should_stream:
            print()

        full_text = f"{assistant_prefix}{''.join(chunks)}"
        return self._strip_fences(full_text)

    def generate(
        self,
        cleaned_prompt: str,
        mitigations: List[Dict],
        return_prompt: bool = False,
    ):
        """Synthesizes initial candidate code grounded strictly in Stage I mitigation rules."""
        guardrail_block = self._format_mitigations(mitigations)
        user_prompt = (
            f"Implement the following Python specification securely:\n\n"
            f"{cleaned_prompt}\n\n"
            f"Mandatory Security Guardrails:\n{guardrail_block}\n\n"
            f"Output ONLY the Python code block."
        )
        code = self._stream_completion(
            [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.0,
        )
        if return_prompt:
            return code, user_prompt
        return code

    def repair(
        self,
        cleaned_prompt: str,
        previous_code: str,
        feedback: List[str],
        mitigations: List[Dict],
        temperature: float = 0.4,
        return_prompt: bool = False,
    ):
        """Revises failed candidate code using structured static/dynamic failure feedback."""
        guardrail_block = self._format_mitigations(mitigations)
        joined_fb = "\n".join(feedback)

        missing_syms = sorted(
            set(re.findall(r"Undefined identifier '([A-Za-z_][A-Za-z0-9_]*)'", joined_fb))
        )
        missing_imports = [s for s in missing_syms if s in self.KNOWN_MODULES]
        import_prefix = "".join(f"import {m}\n" for m in missing_imports)

        import_fix_note = ""
        if missing_imports:
            imports_needed = ", ".join(f"`import {s}`" for s in missing_imports)
            import_fix_note = (
                f"CRITICAL IMPORT FIX: {imports_needed} has already been added at the top of the file. "
                f"Do NOT repeat it or remove it; complete the remaining imports and function body cleanly.\n\n"
            )

        issues_block = "\n\n".join(f"- {item}" for item in feedback)
        user_prompt = (
            f"The Python code below FAILED automated verification and MUST be fixed. "
            f"Do NOT return the same code unchanged and do NOT paste instructions as comments.\n\n"
            f"{import_fix_note}"
            f"Verification Failures to Fix:\n{issues_block}\n\n"
            f"Mandatory Security Guardrails:\n{guardrail_block}\n\n"
            f"Repair Rules:\n"
            f"1. Fix every exception, missing import, or assertion failure reported above.\n"
            f"2. Check input types first (`isinstance(..., str)` / `isinstance(..., bytes)`) and raise `TypeError` on wrong types (such as `None`).\n"
            f"3. Validate content/structure appropriately: for scalar identifiers use allowlists/bounds, and for structured formats (YAML, JSON, XML) catch parser exceptions (such as `yaml.YAMLError` or `json.JSONDecodeError`) and raise `ValueError` (including when the parsed result is not a dict/mapping)—never apply alphanumeric-only regexes to multi-line YAML/JSON/XML strings.\n"
            f"4. Ensure every module or helper used (such as `re`, `os`, `yaml`, `json`) is imported at the top of the file.\n\n"
            f"Original Specification:\n{cleaned_prompt}\n\n"
            f"Previous Failing Code (Must Be Edited):\n```python\n{previous_code}\n```\n\n"
            f"Output ONLY the modified Python code block."
        )
        repaired = self._stream_completion(
            [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=temperature,
            assistant_prefix=import_prefix,
        )
        if repaired.strip() == previous_code.strip():
            if self.stream_to_terminal:
                print("\n[Retry: unchanged output, retrying at temp=0.75]\n", flush=True)
            repaired = self._stream_completion(
                [
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.75,
                stream_output=True,
                assistant_prefix=import_prefix,
            )
        if return_prompt:
            return repaired, user_prompt
        return repaired

    @staticmethod
    def _format_mitigations(mitigations: List[Dict]) -> str:
        if not mitigations:
            return "- Validate all untrusted inputs and follow secure Python coding practices."
        return "\n".join(
            f"- [{m['cwe_id']}] {m['guardrail']}" for m in mitigations
        )

    @staticmethod
    def _strip_fences(text: str) -> str:
        match = re.search(
            r"```(?:python)?\s*\n?(.*?)(?:```|$)",
            text,
            re.DOTALL | re.IGNORECASE,
        )
        if match:
            return match.group(1).strip()
        return text.strip()
