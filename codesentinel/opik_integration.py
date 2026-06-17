from __future__ import annotations

import os
from typing import Optional

from codesentinel.utils.logger import logger

_OPIK_INITIALIZED = False
_OPIK_AVAILABLE = False


def is_opik_available() -> bool:
    return _OPIK_AVAILABLE


def setup_opik(
    project_name: Optional[str] = None,
    workspace: Optional[str] = None,
    api_key: Optional[str] = None,
) -> bool:
    global _OPIK_INITIALIZED, _OPIK_AVAILABLE

    if _OPIK_INITIALIZED:
        return _OPIK_AVAILABLE

    try:
        import opik
    except ImportError:
        logger.debug("opik not installed — skipping Opik instrumentation")
        _OPIK_INITIALIZED = True
        return False

    api_key = api_key or os.environ.get("OPIK_API_KEY")
    workspace = workspace or os.environ.get("OPIK_WORKSPACE")
    project_name = project_name or os.environ.get("OPIK_PROJECT_NAME", "codesentinel")

    try:
        opik.configure(
            api_key=api_key,
            workspace=workspace,
        )
    except Exception as e:
        logger.debug("Opik configure failed: %s", e)

    if project_name:
        os.environ["OPIK_PROJECT_NAME"] = project_name

    _OPIK_AVAILABLE = True
    _OPIK_INITIALIZED = True
    logger.info("Opik tracing initialized (project=%s, workspace=%s)", project_name, workspace)
    return True


def track_openai_client(client) -> None:
    if not _OPIK_AVAILABLE:
        return
    try:
        from opik.integrations.openai import track_openai
        track_openai(client)
        logger.debug("OpenAI client instrumented with Opik")
    except Exception as e:
        logger.debug("Failed to instrument OpenAI client: %s", e)


def build_span_data(
    input_data: dict,
    output_data: Optional[str] = None,
    metadata: Optional[dict] = None,
) -> dict:
    span = {"input": input_data}
    if output_data is not None:
        span["output"] = output_data
    if metadata:
        span["metadata"] = metadata
    return span


def instrument_core() -> None:
    if not _OPIK_AVAILABLE:
        return

    import opik

    from codesentinel.scanners.scanner import Scanner

    Scanner.scan = opik.track(Scanner.scan)
    Scanner.fix = opik.track(Scanner.fix)

    from codesentinel.fix.engine import FixEngine

    FixEngine.generate_fix = opik.track(FixEngine.generate_fix)
    FixEngine.generate_batch_fix = opik.track(FixEngine.generate_batch_fix)
    FixEngine.apply_fix = opik.track(FixEngine.apply_fix)

    from codesentinel.training.trainer import Trainer

    Trainer.run = opik.track(Trainer.run)

    logger.info("Opik instrumentation applied to core classes")
