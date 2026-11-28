import math
from typing import Any

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


def _check_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field '{name}' must be a not empty string")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній словник запису або None.

    Формат внутрішнього запису (dict):
    - cve_id: str — ідентифікатор вразливості
    - description: str | None — перший непорожній англійський опис
    - vuln_status: str | None — статус запису NVD
    - cvss_version: str | None — версія CVSS ("3.1") або None
    - score: float | None — базова оцінка baseScore або None
    - score_source: str | None — джерело вибраної оцінки або None
    - vector: str | None — вектор CVSS або None
    - cvss_data: dict[str, Any] | None — копія словника cvssData вибраної оцінки
    """
    if not isinstance(payload, dict):
        raise TypeError("NVD's responce must be a dictionary")

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("Vulnerabilities must be a list with 1 or 0 elements")

    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise TypeError("Vulnerabilities must contain 'cve'")

    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id does not match with requested")

    vuln_status: str | None = None
    if "vulnStatus" in cve:
        vuln_status = _check_non_empty_str(cve["vulnStatus"], "vulnStatus")

    description: str | None = None
    if "descriptions" in cve:
        descriptions = cve["descriptions"]
        if not isinstance(descriptions, list):
            raise ValueError("Field 'descriptions' must be a list")
        for desc in descriptions:
            if not isinstance(desc, dict):
                raise TypeError("Element 'descriptions' must be a dictionary")
            lang = desc.get("lang")
            val = desc.get("value")
            if not isinstance(lang, str) or not isinstance(val, str):
                raise TypeError("Field 'lang' and 'value' must be type of string")
            if description is None and lang == "en" and val.strip():
                description = val

    base_record: dict[str, Any] = {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return base_record

    if "metrics" not in cve:
        return base_record

    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise TypeError("Field 'metrics' must be a dictionary")

    if "cvssMetricV31" not in metrics:
        return base_record

    v31_list = metrics["cvssMetricV31"]
    if not isinstance(v31_list, list):
        raise TypeError("Field 'cvssMetricV31' must be a list")

    if not v31_list:
        return base_record

    for metric in v31_list:
        if not isinstance(metric, dict):
            raise TypeError("Element 'cvssMetricV31' must be a dictionary")

    selected = next((m for m in v31_list if m.get("type") == "Primary"), v31_list[0])

    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise TypeError("Field 'cvssData' must be a dictionary")

    score = cvss_data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not (0.0 <= score <= 10.0)
    ):
        raise ValueError("Field 'baseScore' must be a number between 0 and 10")

    cvss_version: str | None = None
    if "version" in cvss_data:
        cvss_version = _check_non_empty_str(cvss_data["version"], "version")
        if cvss_version != "3.1":
            raise ValueError("Field 'version' must equal '3.1'")

    vector: str | None = None
    if "vectorString" in cvss_data:
        vector = _check_non_empty_str(cvss_data["vectorString"], "vectorString")

    score_source: str | None = None
    if "source" in selected:
        score_source = _check_non_empty_str(selected["source"], "source")

    base_record["cvss_version"] = cvss_version
    base_record["score"] = float(score)
    base_record["score_source"] = score_source
    base_record["vector"] = vector
    base_record["cvss_data"] = dict(cvss_data)
    return base_record


def build_report(record: dict[str, Any] | None, cve_id: str, variant: int) -> dict[str, Any]:
    """Застосовує правило варіанта до внутрішнього запису та формує словник звіту."""
    if isinstance(variant, bool) or not isinstance(variant, int) or variant not in RULES:
        raise ValueError("Variant must be a integer number between 1 and 15")

    threshold, field, expected = RULES[variant]
    rule = {"threshold": threshold, "field": field, "expected": expected}

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "not_found",
        }

    vuln_status = record["vuln_status"]
    score = record["score"]
    cvss_data = record["cvss_data"]
    observed: str | None = None

    if vuln_status == "Rejected":
        decision = "rejected"
    elif vuln_status is None or score is None or cvss_data is None or field not in cvss_data:
        decision = "insufficient_data"
    else:
        raw_observed = cvss_data[field]
        if not isinstance(raw_observed, str) or raw_observed not in ALLOWED_VALUES[field]:
            raise ValueError(f"Invalid field value '{field}'")
        observed = raw_observed
        decision = "review" if (score >= threshold and observed == expected) else "other"

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": record["description"],
        "vuln_status": vuln_status,
        "cvss_version": record["cvss_version"],
        "score": score,
        "score_source": record["score_source"],
        "vector": record["vector"],
        "rule": rule,
        "observed": observed,
        "decision": decision,
    }
