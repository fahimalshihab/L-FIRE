"""Machine-readable reporting."""
from __future__ import annotations

import json

from ..models import Case, ReconstructionResult


def result_to_dict(case: Case, result: ReconstructionResult) -> dict:
    return {
        "case": json.loads(case.model_dump_json()),
        "result": json.loads(result.model_dump_json()),
    }


def render_json(case: Case, result: ReconstructionResult) -> str:
    return json.dumps(result_to_dict(case, result), indent=2, sort_keys=True)
