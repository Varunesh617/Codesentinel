"""Discovery and loading of trained detectors from the training pipeline."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Optional


def load_trained_detectors(
    detector_path: Optional[Path] = None,
) -> list:
    """Load trained detectors from a ``trained_detectors.py`` module.

    Looks in (in order):
    1. *detector_path* if provided
    2. ``~/.config/codesentinel/trained/trained_detectors.py``
    3. Package-bundled ``analyzers/trained/trained_detectors.py``
    """
    candidates = []
    if detector_path is not None:
        candidates.append(Path(detector_path))
    user_dir = Path.home() / ".config" / "codesentinel" / "trained"
    candidates.append(user_dir / "trained_detectors.py")
    pkg_dir = Path(__file__).parent.parent / "analyzers" / "trained"
    candidates.append(pkg_dir / "trained_detectors.py")

    for path in candidates:
        if path.exists():
            return _import_detectors(path)
    return []


def _import_detectors(module_path: Path) -> list:
    spec = importlib.util.spec_from_file_location("_trained_detectors", module_path)
    if spec is None or spec.loader is None:
        return []
    module = importlib.util.module_from_spec(spec)
    sys.modules["_trained_detectors"] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        return []
    return list(getattr(module, "TRAINED_DETECTORS", []))
