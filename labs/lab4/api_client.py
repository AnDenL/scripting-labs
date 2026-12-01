import os
from typing import Any

import requests

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def build_headers() -> dict[str, str]:
    headers = {"Accept": "application/json"}

    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()

    return headers


def fetch_response(cve_id) -> Any:
    r = requests.get(
        API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    r.raise_for_status()
    if r.status_code != 200:
        raise requests.exceptions.HTTPError(response=r)
    return r.json()
