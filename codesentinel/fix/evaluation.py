from __future__ import annotations

from typing import Optional

from codesentinel.models.finding import Finding
from codesentinel.opik_integration import is_opik_available
from codesentinel.utils.logger import logger


def evaluate_fix(
    finding: Finding,
    original_code: str,
    fixed_code: str,
    file_path: str = "",
) -> Optional[dict]:
    if not is_opik_available():
        return None

    try:
        from opik.evaluation.metrics import Hallucination, Equals

        hallucination = Hallucination()
        equals = Equals()

        context = (
            f"Vulnerability: {finding.title}\n"
            f"Description: {finding.description}\n"
            f"CWE: {finding.cwe or 'N/A'}\n"
            f"Severity: {finding.severity.value}\n"
            f"Category: {finding.category.value}\n"
            f"File: {file_path}\n"
            f"Line: {finding.line}\n"
            f"Original code: {original_code}"
        )

        input_text = f"Fix {finding.title} at {file_path}:{finding.line}"
        hallucination_score = hallucination.score(
            input=input_text,
            output=fixed_code,
            context=[context],
        )
        equals_score = 1.0 if original_code == fixed_code else 0.0

        return {
            "finding_id": finding.id,
            "finding_title": finding.title,
            "hallucination_score": hallucination_score.value if hasattr(hallucination_score, "value") else hallucination_score,
            "hallucination_reason": hallucination_score.reason if hasattr(hallucination_score, "reason") else "",
            "equals_score": equals_score,
            "original_length": len(original_code),
            "fixed_length": len(fixed_code),
        }
    except ImportError:
        logger.debug("Opik evaluation metrics not available")
        return None
    except Exception as e:
        logger.debug("Fix evaluation failed: %s", e)
        return None


def log_fix_experiment(
    experiment_name: str,
    findings: list[Finding],
    fixed_finding_ids: set[str],
    total_findings: int,
    metadata: Optional[dict] = None,
) -> None:
    if not is_opik_available():
        return

    try:
        import opik

        client = opik.Opik()
        dataset_name = f"codesentinel-fixes-{experiment_name}"

        dataset = client.create_dataset(name=dataset_name, description=f"CodeSentinel fix experiment: {experiment_name}")

        for f in findings:
            was_fixed = f.id in fixed_finding_ids
            dataset.insert([
                {
                    "input": f"Fix {f.title} at {f.file}:{f.line}",
                    "expected": "Vulnerability resolved" if was_fixed else "Needs manual review",
                    "metadata": {
                        "finding_id": f.id,
                        "title": f.title,
                        "severity": f.severity.value,
                        "category": f.category.value,
                        "file": f.file,
                        "line": f.line,
                        "fixed": was_fixed,
                        "cwe": f.cwe or "",
                    },
                }
            ])

        logger.info("Logged %d findings to Opik dataset '%s'", len(findings), dataset_name)
    except Exception as e:
        logger.debug("Failed to log experiment: %s", e)
