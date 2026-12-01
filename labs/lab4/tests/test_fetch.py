from unittest.mock import Mock

import pytest
import requests

from labs.lab4 import api_client


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_build_headers(monkeypatch):
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  my-fake-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "my-fake-key",
    }


def test_fetch_errors(monkeypatch):
    bad_resp = Mock(spec=requests.Response)
    bad_resp.status_code = 404
    bad_resp.raise_for_status.side_effect = requests.exceptions.HTTPError(
        response=bad_resp
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=bad_resp))

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response("CVE-2099-10001")

    monkeypatch.setattr(
        api_client.requests, "get", Mock(side_effect=requests.exceptions.Timeout())
    )
    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response("CVE-2099-10001")
