import argparse
import json
import re
from sys import stderr

import requests

from labs.lab4 import analysis
from shared import student

from .api_client import fetch_response

CVE_PATTERN = re.compile("CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def main(argv=None) -> int:
    variant = student.VARIANT_NUMBER
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not (1 <= variant <= 15)
    ):
        print(
            f"Error: Expected variant to be an integer between 1 and 15 but recieved: {variant}",
            file=stderr,
        )
        return 2

    parser = argparse.ArgumentParser(
        description="A program for rating and viewing CVE records from NVD",
    )
    parser.add_argument("--cve", required=True)
    parser.add_argument("--input")

    args = parser.parse_args(argv)

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            f"Error: cve {args.cve} doesn't match the pattern: {CVE_PATTERN.pattern}",
            file=stderr,
        )
        return 2

    try:
        if args.input is not None:
            responce = load_response(args.input)
        else:
            responce = fetch_response(args.cve)

        record = analysis.extract_record(responce, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except requests.exceptions.Timeout:
        print("Error: request to NVD API timed out.", file=stderr)
        return 1
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        print(f"Error: NVD API returned HTTP status {status}.", file=stderr)
        return 1
    except json.JSONDecodeError:
        print("Error: invalid JSON format.", file=stderr)
        return 1
    except requests.exceptions.RequestException:
        print("Error: network failure while querying NVD API.", file=stderr)
        return 1
    except OSError:
        print("Error: failed to read input file.", file=stderr)
        return 1
    except (ValueError, TypeError) as exc:
        print(f"Error: invalid data ({exc}).", file=stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
