"""Machine-readable output: the analysis record or case report as is."""

import json

from app.models.analysis import AnalysisRecord
from app.models.case import CaseReport


def render_json(record: AnalysisRecord | CaseReport) -> str:
    # ASCII output keeps bidi and other invisible characters visible as escapes.
    return json.dumps(record.model_dump(mode="json", by_alias=True), indent=2, ensure_ascii=True)
