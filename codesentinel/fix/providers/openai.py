from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from codesentinel.fix.providers.base import FixProvider
from codesentinel.models.finding import Finding
from codesentinel.opik_integration import is_opik_available, track_openai_client
from codesentinel.utils.logger import logger


class OpenAIProvider(FixProvider):
    name = "openai"

    def __init__(self, model: str = "gpt-4o", api_key: str = "", base_url: str = "https://api.openai.com/v1") -> None:
        self.model = model
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self._instrumented = False

    def is_available(self) -> bool:
        return bool(self.api_key)

    def _ensure_client(self):
        import openai
        client = openai.OpenAI(api_key=self.api_key, base_url=self.base_url)
        if not self._instrumented and is_opik_available():
            track_openai_client(client)
            self._instrumented = True
        return client

    def generate_fix(self, finding: Finding, code_lines: list[str], context_lines: int = 5) -> str | None:
        if not self.is_available():
            logger.warning("OpenAI provider not configured (no API key)")
            return None

        context = self.build_context(finding, code_lines, context_lines)
        prompt = self._build_prompt(finding, context)

        try:
            client = self._ensure_client()
            resp = client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.1,
                max_tokens=500,
            )
            return resp.choices[0].message.content.strip()
        except Exception as e:
            logger.warning("OpenAI error: %s", e)
            return None

    def generate_full_file_fix(
        self,
        file_content: str,
        findings: list[Finding],
        file_path: Path,
        retry_msg: str = "",
    ) -> Optional[str]:
        if not self.is_available():
            logger.warning("OpenAI batch fix: no API key")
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
            client = self._ensure_client()
            resp = client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.1,
                max_tokens=16384,
            )
            result = resp.choices[0].message.content.strip()
            if result.startswith("```"):
                first_newline = result.find("\n")
                if first_newline != -1:
                    result = result[first_newline + 1:]
                if result.endswith("```"):
                    result = result[:-3].strip()
            return result
        except Exception as e:
            logger.warning("OpenAI batch fix error: %s", e)
            return None

    def _build_prompt(self, finding: Finding, context: str) -> str:
        return (
            f"Fix this security vulnerability in the code.\n\n"
            f"Vulnerability: {finding.title}\n"
            f"Description: {finding.description}\n"
            f"CWE: {finding.cwe}\n\n"
            f"Code (line {finding.line} has the issue):\n{context}\n\n"
            f"Return ONLY the corrected code snippet that replaces the vulnerable line. "
            f"No explanation, no markdown."
        )
