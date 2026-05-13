#!/usr/bin/env python3
"""
Splunk custom search command: reschedule

Row-driven usage:
  | inputlookup reschedules.csv
  | reschedule

  | inputlookup reschedules.csv
  | reschedule title=savedsearch_name app=splunk_app cron=desired_cron

  | inputlookup reschedules.csv
  | reschedule title=savedsearch_name app=splunk_app cron=desired_cron dry_run=true

  | inputlookup reschedules.csv
  | reschedule stop_on_error=true

Default input field names:
  title -> saved search title/name
  app   -> Splunk app/context
  cron  -> new_cron

Command-level options:
  owner=nobody
  enable=true
  dry_run=false
  stop_on_error=false

Example input rows:
  title,app,new_cron
  My Saved Search,search,*/15 * * * *
  Daily KPI,my_app,0 2 * * *
"""

from __future__ import annotations

import csv
import io
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, Iterable, List, Tuple


DEFAULT_OWNER = "nobody"
DEFAULT_SPLUNKD_URI = "https://127.0.0.1:8089"

DEFAULT_TITLE_FIELD = "title"
DEFAULT_APP_FIELD = "app"
DEFAULT_CRON_FIELD = "new_cron"

APP_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
OWNER_RE = re.compile(r"^[A-Za-z0-9_.@-]+$")


RESULT_FIELDS = [
    "_time",
    "reschedule_status",
    "reschedule_app",
    "reschedule_owner",
    "reschedule_title",
    "reschedule_cron_schedule",
    "reschedule_enabled",
    "reschedule_dry_run",
    "reschedule_stop_on_error",
    "reschedule_endpoint",
    "reschedule_http_status",
    "reschedule_message",
]


def parse_bool(value: object, default: bool = False) -> bool:
    if value is None or value == "":
        return default

    return str(value).strip().lower() in {"1", "true", "t", "yes", "y", "on"}


def parse_kv_args(argv: Iterable[str]) -> Dict[str, str]:
    """
    Parse Splunk's key=value command-line arguments.

    Keys are normalized to lowercase.
    Values are preserved because field names may be case-sensitive.
    """
    args: Dict[str, str] = {}

    for token in argv:
        if "=" not in token:
            continue

        key, value = token.split("=", 1)
        key = key.strip().lower()
        value = value.strip()

        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]

        args[key] = value

    return args


def read_splunk_header() -> Dict[str, str]:
    """
    Read legacy custom-command header until the blank line before CSV input.

    Requires commands.conf:
      enableheader = true
      passauth = true
    """
    header: Dict[str, str] = {}

    for raw in sys.stdin:
        line = raw.rstrip("\r\n")

        if line == "":
            break

        if ":" in line:
            key, value = line.split(":", 1)
            header[key.strip()] = value.strip()

    return header


def build_output_fields(input_fields: List[str]) -> List[str]:
    """
    Preserve incoming fields and append command result fields.
    """
    fields = list(input_fields)

    for field in RESULT_FIELDS:
        if field not in fields:
            fields.append(field)

    return fields


def fail(message: str, **fields: object) -> None:
    """
    Emit a single fatal command-level error.

    Used only for failures that prevent processing any input rows, such as a
    missing Splunk session key or missing CSV input.
    """
    row = {
        "_time": int(time.time()),
        "reschedule_status": "error",
        "reschedule_message": message,
        "reschedule_http_status": fields.pop("reschedule_http_status", ""),
        **fields,
    }

    out = io.StringIO()
    writer = csv.DictWriter(
        out,
        fieldnames=RESULT_FIELDS,
        extrasaction="ignore",
        lineterminator="\n",
    )

    writer.writeheader()
    writer.writerow({field: row.get(field, "") for field in RESULT_FIELDS})

    sys.stdout.write(out.getvalue())
    sys.stdout.flush()
    sys.exit(0)


def validate_cron(cron: str) -> Tuple[bool, str]:
    """
    Splunk saved searches use five-field cron strings for cron_schedule.
    """
    parts = cron.split()

    if len(parts) != 5:
        return False, "cron must contain exactly five fields: minute hour day-of-month month day-of-week"

    # Deliberately conservative validation:
    # prevent obvious malformed values, but let splunkd do final semantic validation.
    allowed = re.compile(r"^[A-Za-z0-9,*/?\-#LW]+$")

    for idx, part in enumerate(parts, start=1):
        if not allowed.match(part):
            return False, f"cron field {idx} contains unsupported characters"

    return True, ""


def endpoint_for(splunkd_uri: str, owner: str, app: str, search_name: str) -> str:
    safe_owner = urllib.parse.quote(owner, safe="")
    safe_app = urllib.parse.quote(app, safe="")
    safe_search = urllib.parse.quote(search_name, safe="")

    return f"{splunkd_uri.rstrip('/')}/servicesNS/{safe_owner}/{safe_app}/saved/searches/{safe_search}"


def post_reschedule(endpoint: str, session_key: str, cron: str, enable: bool) -> Tuple[int, str]:
    body = urllib.parse.urlencode({
        "cron_schedule": cron,
        "is_scheduled": "1" if enable else "0",
    }).encode("utf-8")

    request = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Splunk {session_key}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )

    # Splunk's local management port commonly uses a certificate that does not
    # validate cleanly against 127.0.0.1. The token is still sent only to local splunkd.
    context = ssl._create_unverified_context()

    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            payload = response.read().decode("utf-8", errors="replace")
            return int(response.getcode()), payload[:2000]

    except urllib.error.HTTPError as exc:
        payload = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), payload[:2000]

    except Exception as exc:  # noqa: BLE001 - return exception to Splunk output
        return 0, f"{type(exc).__name__}: {exc}"


def row_error(
    row: Dict[str, object],
    message: str,
    *,
    app: str = "",
    owner: str = "",
    title: str = "",
    cron: str = "",
    enable: bool = True,
    dry_run: bool = False,
    stop_on_error: bool = False,
    endpoint: str = "",
    http_status: object = "",
) -> Dict[str, object]:
    output = dict(row)

    output.update({
        "_time": int(time.time()),
        "reschedule_status": "error",
        "reschedule_app": app,
        "reschedule_owner": owner,
        "reschedule_title": title,
        "reschedule_cron_schedule": cron,
        "reschedule_enabled": int(enable),
        "reschedule_dry_run": int(dry_run),
        "reschedule_stop_on_error": int(stop_on_error),
        "reschedule_endpoint": endpoint,
        "reschedule_http_status": http_status,
        "reschedule_message": message,
    })

    return output


def process_row(
    row: Dict[str, object],
    *,
    title_field: str,
    app_field: str,
    cron_field: str,
    owner: str,
    enable: bool,
    dry_run: bool,
    stop_on_error: bool,
    splunkd_uri: str,
    session_key: str,
) -> Dict[str, object]:
    title = str(row.get(title_field, "") or "").strip()
    app = str(row.get(app_field, "") or "").strip()
    cron = str(row.get(cron_field, "") or "").strip()

    base = {
        "app": app,
        "owner": owner,
        "title": title,
        "cron": cron,
        "enable": enable,
        "dry_run": dry_run,
        "stop_on_error": stop_on_error,
    }

    if not title:
        return row_error(
            row,
            f"missing required input field value: {title_field}",
            **base,
        )

    if not app:
        return row_error(
            row,
            f"missing required input field value: {app_field}",
            **base,
        )

    if not cron:
        return row_error(
            row,
            f"missing required input field value: {cron_field}",
            **base,
        )

    if not APP_RE.match(app):
        return row_error(
            row,
            "invalid app: use only letters, numbers, underscore, hyphen, or dot",
            **base,
        )

    if not OWNER_RE.match(owner):
        return row_error(
            row,
            "invalid owner: use only letters, numbers, underscore, hyphen, dot, or @",
            **base,
        )

    valid, reason = validate_cron(cron)
    if not valid:
        return row_error(row, reason, **base)

    endpoint = endpoint_for(splunkd_uri, owner, app, title)

    output = dict(row)

    if dry_run:
        output.update({
            "_time": int(time.time()),
            "reschedule_status": "dry_run",
            "reschedule_app": app,
            "reschedule_owner": owner,
            "reschedule_title": title,
            "reschedule_cron_schedule": cron,
            "reschedule_enabled": int(enable),
            "reschedule_dry_run": int(dry_run),
            "reschedule_stop_on_error": int(stop_on_error),
            "reschedule_endpoint": endpoint,
            "reschedule_http_status": "",
            "reschedule_message": "validated row; no POST performed",
        })
        return output

    http_status, payload = post_reschedule(endpoint, session_key, cron, enable)
    ok = 200 <= http_status < 300

    output.update({
        "_time": int(time.time()),
        "reschedule_status": "success" if ok else "error",
        "reschedule_app": app,
        "reschedule_owner": owner,
        "reschedule_title": title,
        "reschedule_cron_schedule": cron,
        "reschedule_enabled": int(enable),
        "reschedule_dry_run": int(dry_run),
        "reschedule_stop_on_error": int(stop_on_error),
        "reschedule_endpoint": endpoint,
        "reschedule_http_status": http_status,
        "reschedule_message": "saved search rescheduled" if ok else payload,
    })

    return output


def main() -> None:
    args = parse_kv_args(sys.argv[1:])
    header = read_splunk_header()

    title_field = args.get("title", DEFAULT_TITLE_FIELD).strip() or DEFAULT_TITLE_FIELD
    app_field = args.get("app", DEFAULT_APP_FIELD).strip() or DEFAULT_APP_FIELD
    cron_field = args.get("cron", DEFAULT_CRON_FIELD).strip() or DEFAULT_CRON_FIELD

    owner = args.get("owner", DEFAULT_OWNER).strip() or DEFAULT_OWNER
    enable = parse_bool(args.get("enable"), default=True)
    dry_run = parse_bool(args.get("dry_run"), default=False)
    stop_on_error = parse_bool(args.get("stop_on_error"), default=False)

    session_key = header.get("sessionKey", "")
    if not session_key:
        fail(
            "missing sessionKey; check commands.conf has enableheader=true and passauth=true",
            reschedule_owner=owner,
            reschedule_enabled=int(enable),
            reschedule_dry_run=int(dry_run),
            reschedule_stop_on_error=int(stop_on_error),
        )

    splunkd_uri = header.get("serverUri") or header.get("serverURI") or DEFAULT_SPLUNKD_URI

    reader = csv.DictReader(sys.stdin)

    if reader.fieldnames is None:
        fail(
            "missing CSV input; this command must receive piped rows",
            reschedule_owner=owner,
            reschedule_enabled=int(enable),
            reschedule_dry_run=int(dry_run),
            reschedule_stop_on_error=int(stop_on_error),
        )

    fieldnames = build_output_fields(reader.fieldnames)

    writer = csv.DictWriter(
        sys.stdout,
        fieldnames=fieldnames,
        extrasaction="ignore",
        lineterminator="\n",
    )

    writer.writeheader()
    sys.stdout.flush()

    for row in reader:
        result = process_row(
            row,
            title_field=title_field,
            app_field=app_field,
            cron_field=cron_field,
            owner=owner,
            enable=enable,
            dry_run=dry_run,
            stop_on_error=stop_on_error,
            splunkd_uri=splunkd_uri,
            session_key=session_key,
        )

        writer.writerow({field: result.get(field, "") for field in fieldnames})
        sys.stdout.flush()

        if stop_on_error and result.get("reschedule_status") == "error":
            break


if __name__ == "__main__":
    main()
