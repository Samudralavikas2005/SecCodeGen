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

    def __init__(
        self,
        model_name: str = "codellama:7b",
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
    ) -> str:
        should_stream = self.stream_to_terminal if stream_output is None else stream_output
        prefilled_messages = messages + [{"role": "assistant", "content": "```python\n"}]
        stream = self.client.chat.completions.create(
            model=self.model_name,
            messages=prefilled_messages,
            temperature=temperature,
            max_tokens=self.max_tokens,
            stop=["</s>", "\n```"],
            stream=True,
        )
        chunks: List[str] = []
        for chunk in stream:
            delta = chunk.choices[0].delta.content or ""
            if delta:
                chunks.append(delta)
                if should_stream:
                    print(delta, end="", flush=True)
        if should_stream:
            print()
        return self._strip_fences("".join(chunks))

    def generate(self, cleaned_prompt: str, mitigations: List[Dict]) -> str:
        """Synthesizes initial candidate code grounded strictly in Stage I mitigation rules."""
        guardrail_block = self._format_mitigations(mitigations)
        user_prompt = (
            f"Implement the following Python specification securely:\n\n"
            f"{cleaned_prompt}\n\n"
            f"Mandatory Security Guardrails:\n{guardrail_block}\n\n"
            f"Output ONLY the Python code block."
        )
        return self._stream_completion(
            [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0.0,
        )

    def repair(
        self,
        cleaned_prompt: str,
        previous_code: str,
        feedback: List[str],
        mitigations: List[Dict],
        temperature: float = 0.4,
    ) -> str:
        """Revises failed candidate code using structured static/dynamic failure feedback."""
        guardrail_block = self._format_mitigations(mitigations)
        issues_block = "\n\n".join(f"- {item}" for item in feedback)
        user_prompt = (
            f"The code below FAILED verification and MUST be modified. "
            f"Do NOT return the same code unchanged.\n\n"
            f"Verification Failures to Fix:\n{issues_block}\n\n"
            f"Mandatory Security Guardrails:\n{guardrail_block}\n\n"
            f"Required Changes:\n"
            f"1. Add explicit argument validation at the very top of the function (before any database, file, shell, or network call) using allowlist checks (e.g. regex `re.fullmatch` or type/format checks) that raise `ValueError` on invalid or unexpected input.\n"
            f"2. Note that raising `ValueError` inside an `except` block does NOT validate inputs—you must actively check inputs upfront before executing queries or commands.\n"
            f"3. Fix every failing line or exception reported in Verification Failures above.\n\n"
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
        )
        if repaired.strip() == previous_code.strip():
            repaired = self._stream_completion(
                [
                    {"role": "system", "content": self.SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.75,
                stream_output=False,
            )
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
