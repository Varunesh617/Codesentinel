from __future__ import annotations

import requests

from codesentinel.fix.providers.base import FixProvider
from codesentinel.models.finding import Finding
from codesentinel.utils.logger import logger


class OllamaProvider(FixProvider):
    name = "ollama"

    def __init__(self, model: str = "codellama:7b", host: str = "http://localhost:11434") -> None:
        self.model = model
        self.host = host.rstrip("/")

    def is_available(self) -> bool:
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=3)
            return resp.status_code == 200
        except Exception:
            return False

    def generate_fix(self, finding: Finding, code_lines: list[str], context_lines: int = 5) -> str | None:
        if not self.is_available():
            logger.warning("Ollama not available at %s", self.host)
            return None

        context = self.build_context(finding, code_lines, context_lines)
        prompt = self._build_prompt(finding, context)

        try:
            resp = requests.post(
                f"{self.host}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False},
                timeout=30,
            )
            if resp.status_code == 200:
                return resp.json().get("response", "").strip()
            logger.warning("Ollama returned status %d", resp.status_code)
            return None
        except Exception as e:
            logger.warning("Ollama error: %s", e)
            return None

    def _build_prompt(self, finding: Finding, context: str) -> str:
        return (
            f"Fix the following security vulnerability in the code.\n\n"
            f"Vulnerability: {finding.title}\n"
            f"Description: {finding.description}\n"
            f"CWE: {finding.cwe}\n\n"
            f"Code with issue (at the indicated line):\n```\n{context}\n```\n\n"
            f"Output ONLY the corrected line(s) that replace the vulnerable line {finding.line}. "
            f"Do NOT include any explanation or markdown formatting."
        )

    def generate_full_file_fix(
        self,
        file_content: str,
        findings: list[Finding],
        file_path: Path,
        retry_msg: str = "",
    ) -> str | None:
        if not self.is_available():
            logger.warning("Ollama batch fix: not available at %s", self.host)
            return None

        issues_lines = []
        for f in findings:
            cwe = f"  CWE: {f.cwe}" if f.cwe else ""
            issues_lines.append(
                f"- Line {f.line} ({f.severity.value}): {f.title}\n"
                f"  Description: {f.description}\n{cwe}"
            )
        issues_text = "\n".join(issues_lines)

        prompt = (
            f"Fix all security vulnerabilities and code quality issues in the file below.\n\n"
            f"Issues to fix:\n{issues_text}\n\n"
            f"File: {file_path.name}\n\n"
            f"```\n{file_content}\n```\n\n"
            f"Return ONLY the corrected file content. No explanations, no markdown code fences."
        )
        if retry_msg:
            prompt += f"\n\n{retry_msg}"

        try:
            resp = requests.post(
                f"{self.host}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False},
                timeout=120,
            )
            if resp.status_code == 200:
                result = resp.json().get("response", "").strip()
                if result.startswith("```"):
                    first_newline = result.find("\n")
                    if first_newline != -1:
                        result = result[first_newline + 1:]
                    if result.endswith("```"):
                        result = result[:-3].strip()
                return result
            logger.warning("Ollama batch fix returned status %d", resp.status_code)
            return None
        except Exception as e:
            logger.warning("Ollama batch fix error: %s", e)
            return None
