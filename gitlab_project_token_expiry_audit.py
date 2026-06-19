#!/usr/bin/env python3
"""Audit expiring GitLab project access tokens using the GitLab REST API."""

from __future__ import annotations

import argparse
import configparser
import logging
import math
import os
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter


DEFAULT_SUFFIXES = "_preprod,_prod"
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
MAX_RETRIES = 4
STATUS_PRIORITY = {"EXPIRED": 0, "EXPIRING": 1, "VALID": 2}
LOGGER = logging.getLogger("gitlab_project_token_expiry_audit")


class ConfigurationError(ValueError):
    """Raised when resolved configuration is missing or invalid."""


class GitLabAPIError(RuntimeError):
    """Raised when a GitLab API request cannot be completed."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        project_id: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.project_id = project_id


@dataclass(frozen=True)
class ResolvedConfig:
    """Validated configuration used by the audit."""

    gitlab_url: str
    gitlab_admin_token: str
    threshold_days: int
    delay_seconds: float
    suffixes: tuple[str, ...]
    report_all: bool
    include_no_expiry: bool
    timeout: float
    verbose: bool
    insecure: bool
    fail_on_findings: bool
    config_path: Path


@dataclass(frozen=True)
class ReportRow:
    """A normalized matching project access token."""

    project_id: int
    project_name: str
    token_name: str
    status: str
    days_left: int | None


@dataclass
class ScanResult:
    """Aggregated counters and report rows for a completed scan."""

    scanned_projects: int = 0
    matching_tokens: int = 0
    expiring_tokens: int = 0
    expired_tokens: int = 0
    no_expiry_tokens: int = 0
    project_failures: int = 0
    rows: list[ReportRow] = field(default_factory=list)


def get_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments without applying configuration defaults."""

    parser = argparse.ArgumentParser(
        description="Audit GitLab project access token expiration dates."
    )
    parser.add_argument(
        "--config",
        type=Path,
        help="Use this INI file instead of config.ini next to the script.",
    )
    parser.add_argument("--gitlab-url")
    parser.add_argument("--gitlab-token")
    parser.add_argument("--threshold-days")
    parser.add_argument("--delay-seconds")
    parser.add_argument("--suffixes")
    parser.add_argument(
        "--report-all",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument(
        "--include-no-expiry",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument("--timeout")
    parser.add_argument(
        "--verbose",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument(
        "--insecure",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    parser.add_argument(
        "--fail-on-findings",
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    return parser.parse_args(argv)


def load_config_file(path: Path) -> dict[str, str]:
    """Load supported values from an INI file; a missing file is acceptable."""

    if not path.is_file():
        return {}

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open("r", encoding="utf-8") as config_file:
            parser.read_file(config_file)
    except (OSError, configparser.Error) as exc:
        raise ConfigurationError(f"Could not read configuration file {path}: {exc}") from exc

    values: dict[str, str] = {}
    for section in ("gitlab", "scan"):
        if parser.has_section(section):
            values.update(dict(parser.items(section)))
    return values


def _select_value(
    cli_value: Any,
    environment: Mapping[str, str],
    env_name: str,
    file_values: Mapping[str, str],
    ini_name: str,
    default: Any,
) -> Any:
    if cli_value is not None:
        return cli_value
    if env_name in environment:
        return environment[env_name]
    if ini_name in file_values:
        return file_values[ini_name]
    return default


def _parse_bool(value: Any, setting_name: str) -> bool:
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in {"true", "yes", "1"}:
        return True
    if normalized in {"false", "no", "0"}:
        return False
    raise ConfigurationError(
        f"{setting_name} must be one of: true, false, yes, no, 1, 0"
    )


def _parse_int(value: Any, setting_name: str) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"{setting_name} must be an integer") from exc


def _parse_float(value: Any, setting_name: str) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"{setting_name} must be a number") from exc


def resolve_config(
    args: argparse.Namespace,
    file_values: Mapping[str, str],
    environment: Mapping[str, str] | None = None,
    *,
    config_path: Path | None = None,
) -> ResolvedConfig:
    """Resolve and validate CLI, environment, INI, and default values."""

    env = os.environ if environment is None else environment
    selected_config_path = config_path or args.config or (
        Path(__file__).resolve().parent / "config.ini"
    )

    gitlab_url = str(
        _select_value(
            args.gitlab_url,
            env,
            "GITLAB_URL",
            file_values,
            "gitlab_url",
            "",
        )
    ).strip()
    admin_token = str(
        _select_value(
            args.gitlab_token,
            env,
            "GITLAB_ADMIN_TOKEN",
            file_values,
            "gitlab_admin_token",
            "",
        )
    ).strip()
    threshold_days = _parse_int(
        _select_value(
            args.threshold_days,
            env,
            "GITLAB_THRESHOLD_DAYS",
            file_values,
            "threshold_days",
            14,
        ),
        "threshold_days",
    )
    delay_seconds = _parse_float(
        _select_value(
            args.delay_seconds,
            env,
            "GITLAB_DELAY_SECONDS",
            file_values,
            "delay_seconds",
            1.0,
        ),
        "delay_seconds",
    )
    suffix_value = str(
        _select_value(
            args.suffixes,
            env,
            "GITLAB_SUFFIXES",
            file_values,
            "suffixes",
            DEFAULT_SUFFIXES,
        )
    )
    timeout = _parse_float(
        _select_value(
            args.timeout,
            env,
            "GITLAB_TIMEOUT",
            file_values,
            "timeout",
            30,
        ),
        "timeout",
    )

    bool_settings = {
        "report_all": ("GITLAB_REPORT_ALL", False),
        "include_no_expiry": ("GITLAB_INCLUDE_NO_EXPIRY", False),
        "verbose": ("GITLAB_VERBOSE", False),
        "insecure": ("GITLAB_INSECURE", False),
        "fail_on_findings": ("GITLAB_FAIL_ON_FINDINGS", False),
    }
    resolved_bools: dict[str, bool] = {}
    for name, (env_name, default) in bool_settings.items():
        raw_value = _select_value(
            getattr(args, name),
            env,
            env_name,
            file_values,
            name,
            default,
        )
        resolved_bools[name] = _parse_bool(raw_value, name)

    suffixes = tuple(part.strip() for part in suffix_value.split(",") if part.strip())
    if not gitlab_url:
        raise ConfigurationError(
            "GitLab URL is required (--gitlab-url, GITLAB_URL, or config.ini)."
        )
    if not admin_token:
        raise ConfigurationError(
            "GitLab admin token is required "
            "(--gitlab-token, GITLAB_ADMIN_TOKEN, or config.ini)."
        )
    if threshold_days < 0:
        raise ConfigurationError("threshold_days must be greater than or equal to 0")
    if not math.isfinite(delay_seconds) or delay_seconds < 0:
        raise ConfigurationError("delay_seconds must be greater than or equal to 0")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ConfigurationError("timeout must be greater than 0")
    if not suffixes:
        raise ConfigurationError("At least one non-empty token suffix is required")

    return ResolvedConfig(
        gitlab_url=gitlab_url.rstrip("/"),
        gitlab_admin_token=admin_token,
        threshold_days=threshold_days,
        delay_seconds=delay_seconds,
        suffixes=suffixes,
        report_all=resolved_bools["report_all"],
        include_no_expiry=resolved_bools["include_no_expiry"],
        timeout=timeout,
        verbose=resolved_bools["verbose"],
        insecure=resolved_bools["insecure"],
        fail_on_findings=resolved_bools["fail_on_findings"],
        config_path=selected_config_path,
    )


def create_session(config: ResolvedConfig) -> requests.Session:
    """Create an authenticated HTTP session."""

    session = requests.Session()
    session.headers.update(
        {
            "PRIVATE-TOKEN": config.gitlab_admin_token,
            "Accept": "application/json",
            "User-Agent": "gitlab-project-token-expiry-audit/1.0",
        }
    )
    adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10, max_retries=0)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.verify = not config.insecure
    return session


def _retry_delay(response: requests.Response | None, attempt: int) -> float:
    if response is not None:
        retry_after = response.headers.get("Retry-After", "").strip()
        if retry_after:
            try:
                return max(0.0, float(retry_after))
            except ValueError:
                try:
                    retry_at = parsedate_to_datetime(retry_after)
                    if retry_at.tzinfo is None:
                        retry_at = retry_at.replace(tzinfo=timezone.utc)
                    return max(
                        0.0,
                        (retry_at - datetime.now(timezone.utc)).total_seconds(),
                    )
                except (TypeError, ValueError, OverflowError):
                    pass
    return float(2**attempt)


def _get_json(
    session: requests.Session,
    url: str,
    *,
    params: Mapping[str, Any],
    timeout: float,
    project_id: int | None = None,
) -> tuple[list[dict[str, Any]], requests.Response]:
    """GET a JSON list, retrying transient failures with exponential backoff."""

    last_error: requests.RequestException | None = None
    for attempt in range(MAX_RETRIES + 1):
        response: requests.Response | None = None
        try:
            response = session.get(url, params=params, timeout=timeout)
        except requests.RequestException as exc:
            last_error = exc
            if attempt == MAX_RETRIES:
                break
            delay = _retry_delay(None, attempt)
            LOGGER.warning(
                "Transient network error%s; retrying in %.1f seconds",
                f" for project {project_id}" if project_id is not None else "",
                delay,
            )
            time.sleep(delay)
            continue

        if response.status_code in RETRYABLE_STATUS_CODES and attempt < MAX_RETRIES:
            delay = _retry_delay(response, attempt)
            LOGGER.warning(
                "GitLab returned HTTP %s%s; retrying in %.1f seconds",
                response.status_code,
                f" for project {project_id}" if project_id is not None else "",
                delay,
            )
            time.sleep(delay)
            continue

        if not response.ok:
            raise GitLabAPIError(
                f"GitLab API returned HTTP {response.status_code}",
                status_code=response.status_code,
                project_id=project_id,
            )

        try:
            payload = response.json()
        except requests.JSONDecodeError as exc:
            raise GitLabAPIError(
                "GitLab API returned invalid JSON",
                status_code=response.status_code,
                project_id=project_id,
            ) from exc
        if not isinstance(payload, list):
            raise GitLabAPIError(
                "GitLab API returned an unexpected response shape",
                status_code=response.status_code,
                project_id=project_id,
            )
        return payload, response

    message = "GitLab API request failed after retries"
    if project_id is not None:
        message += f" for project {project_id}"
    raise GitLabAPIError(message, project_id=project_id) from last_error


def _iter_paginated(
    session: requests.Session,
    url: str,
    *,
    timeout: float,
    project_id: int | None = None,
) -> Iterator[dict[str, Any]]:
    page = "1"
    seen_pages: set[str] = set()
    while page:
        if page in seen_pages:
            raise GitLabAPIError(
                f"GitLab pagination repeated page {page}",
                project_id=project_id,
            )
        seen_pages.add(page)
        payload, response = _get_json(
            session,
            url,
            params={"per_page": 100, "page": page},
            timeout=timeout,
            project_id=project_id,
        )
        yield from payload
        page = response.headers.get("X-Next-Page", "").strip()


def iter_projects(
    session: requests.Session,
    config: ResolvedConfig,
) -> Iterator[dict[str, Any]]:
    """Yield every project visible to the admin token."""

    yield from _iter_paginated(
        session,
        f"{config.gitlab_url}/api/v4/projects",
        timeout=config.timeout,
    )


def iter_project_access_tokens(
    session: requests.Session,
    config: ResolvedConfig,
    project_id: int,
) -> Iterator[dict[str, Any]]:
    """Yield every project access token for one project."""

    yield from _iter_paginated(
        session,
        f"{config.gitlab_url}/api/v4/projects/{project_id}/access_tokens",
        timeout=config.timeout,
        project_id=project_id,
    )


def matches_suffix(token_name: str, suffixes: Sequence[str]) -> bool:
    """Return whether a token name ends with a configured, case-sensitive suffix."""

    return token_name.endswith(tuple(suffixes))


def calculate_days_left(expires_at: str, today: date | None = None) -> int:
    """Calculate calendar days from the current UTC date to expiration."""

    current_date = today or datetime.now(timezone.utc).date()
    try:
        expiration_date = date.fromisoformat(expires_at)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid expires_at date: {expires_at!r}") from exc
    return (expiration_date - current_date).days


def _status_for(days_left: int, threshold_days: int) -> str:
    if days_left < 0:
        return "EXPIRED"
    if days_left <= threshold_days:
        return "EXPIRING"
    return "VALID"


def scan_project(
    session: requests.Session,
    config: ResolvedConfig,
    project: Mapping[str, Any],
    *,
    today: date | None = None,
) -> tuple[list[ReportRow], int]:
    """Scan one project and return normalized rows plus malformed token count."""

    project_id = int(project["id"])
    project_name = str(project.get("name") or project.get("path") or project_id)
    rows: list[ReportRow] = []
    malformed_count = 0

    for token in iter_project_access_tokens(session, config, project_id):
        token_name = str(token.get("name") or "")
        token_id = token.get("id", "unknown")
        if token.get("revoked") is True:
            LOGGER.debug(
                "Skipping revoked token %r (ID %s) in project %s",
                _sanitize_field(token_name),
                token_id,
                project_id,
            )
            continue
        if token.get("active") is False:
            LOGGER.debug(
                "Skipping inactive token %r (ID %s) in project %s: expires_at=%s",
                _sanitize_field(token_name),
                token_id,
                project_id,
                token.get("expires_at") or "NO_EXPIRY",
            )
            continue
        if not matches_suffix(token_name, config.suffixes):
            continue

        expires_at = token.get("expires_at")
        if expires_at in (None, ""):
            rows.append(
                ReportRow(
                    project_id=project_id,
                    project_name=project_name,
                    token_name=token_name,
                    status="NO_EXPIRY",
                    days_left=None,
                )
            )
            LOGGER.debug(
                "Matched token %r (ID %s) in project %s: "
                "expires_at=NO_EXPIRY, status=NO_EXPIRY",
                _sanitize_field(token_name),
                token_id,
                project_id,
            )
            continue

        try:
            days_left = calculate_days_left(str(expires_at), today)
        except ValueError:
            malformed_count += 1
            LOGGER.error(
                "Project %s token %r has invalid expires_at value; skipping token",
                project_id,
                _sanitize_field(token_name),
            )
            continue
        rows.append(
            ReportRow(
                project_id=project_id,
                project_name=project_name,
                token_name=token_name,
                status=_status_for(days_left, config.threshold_days),
                days_left=days_left,
            )
        )
        LOGGER.debug(
            "Matched token %r (ID %s) in project %s: "
            "expires_at=%s, days_left=%s, status=%s",
            _sanitize_field(token_name),
            token_id,
            project_id,
            expires_at,
            days_left,
            _status_for(days_left, config.threshold_days),
        )
    return rows, malformed_count


def _sanitize_field(value: str) -> str:
    return value.replace("|", "/").replace("\r", " ").replace("\n", " ")


def _row_sort_key(row: ReportRow) -> tuple[int, int, str, str]:
    return (
        STATUS_PRIORITY[row.status],
        row.days_left if row.days_left is not None else 0,
        row.project_name,
        row.token_name,
    )


def _print_table(rows: Sequence[ReportRow]) -> None:
    print("project id | project name | access token name | expire in (days)")
    for row in rows:
        days = "NO_EXPIRY" if row.days_left is None else str(row.days_left)
        print(
            f"{row.project_id} | {_sanitize_field(row.project_name)} | "
            f"{_sanitize_field(row.token_name)} | {days}"
        )


def print_report(result: ScanResult, config: ResolvedConfig) -> None:
    """Print the scan summary and requested report tables to stdout."""

    print(f"Scanned projects: {result.scanned_projects}")
    print(f"Scanned matching access tokens: {result.matching_tokens}")
    print(f"Expiring within threshold: {result.expiring_tokens}")
    print(f"Expired tokens: {result.expired_tokens}")
    print(f"Tokens without expiration: {result.no_expiry_tokens}")
    print(f"Threshold days: {config.threshold_days}")
    print()

    dated_rows = [row for row in result.rows if row.status != "NO_EXPIRY"]
    if not config.report_all:
        dated_rows = [
            row for row in dated_rows if row.status in {"EXPIRED", "EXPIRING"}
        ]
    _print_table(sorted(dated_rows, key=_row_sort_key))

    if config.include_no_expiry:
        no_expiry_rows = sorted(
            (row for row in result.rows if row.status == "NO_EXPIRY"),
            key=lambda row: (row.project_name, row.token_name),
        )
        print()
        print("Tokens without expiration:")
        print()
        _print_table(no_expiry_rows)


def _log_resolved_config(config: ResolvedConfig) -> None:
    LOGGER.debug("Resolved configuration:")
    LOGGER.debug("  config_path=%s", config.config_path)
    LOGGER.debug("  gitlab_url=%s", config.gitlab_url)
    LOGGER.debug("  threshold_days=%s", config.threshold_days)
    LOGGER.debug("  delay_seconds=%s", config.delay_seconds)
    LOGGER.debug("  suffixes=%s", ",".join(config.suffixes))
    LOGGER.debug("  report_all=%s", config.report_all)
    LOGGER.debug("  include_no_expiry=%s", config.include_no_expiry)
    LOGGER.debug("  timeout=%s", config.timeout)
    LOGGER.debug("  verbose=%s", config.verbose)
    LOGGER.debug("  insecure=%s", config.insecure)
    LOGGER.debug("  fail_on_findings=%s", config.fail_on_findings)


def _log_project_error(error: GitLabAPIError, project_id: int) -> None:
    if error.status_code in {401, 403, 404}:
        LOGGER.error(
            "Cannot access tokens for project %s: HTTP %s; continuing",
            project_id,
            error.status_code,
        )
    else:
        LOGGER.error(
            "Failed to scan project %s: %s; continuing",
            project_id,
            error,
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the audit and return its documented process exit code."""

    args = get_cli_args(argv)
    config_path = args.config or (Path(__file__).resolve().parent / "config.ini")
    try:
        file_values = load_config_file(config_path)
        config = resolve_config(args, file_values, config_path=config_path)
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    logging.basicConfig(
        level=logging.DEBUG if config.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    _log_resolved_config(config)
    if config.insecure:
        LOGGER.warning(
            "TLS certificate verification is disabled; HTTPS connections are insecure."
        )
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

    session = create_session(config)
    result = ScanResult()

    try:
        projects = iter_projects(session, config)
        for project in projects:
            try:
                project_id = int(project["id"])
            except (KeyError, TypeError, ValueError):
                LOGGER.error("GitLab returned a project without a valid ID; skipping")
                result.project_failures += 1
                continue

            result.scanned_projects += 1
            try:
                rows, malformed_count = scan_project(session, config, project)
                result.project_failures += malformed_count
                result.rows.extend(rows)
                result.matching_tokens += len(rows) + malformed_count
                result.expiring_tokens += sum(
                    row.status == "EXPIRING" for row in rows
                )
                result.expired_tokens += sum(row.status == "EXPIRED" for row in rows)
                result.no_expiry_tokens += sum(
                    row.status == "NO_EXPIRY" for row in rows
                )
            except GitLabAPIError as exc:
                result.project_failures += 1
                _log_project_error(exc, project_id)
            except (TypeError, ValueError, KeyError) as exc:
                result.project_failures += 1
                LOGGER.error(
                    "Invalid data while scanning project %s: %s; continuing",
                    project_id,
                    exc,
                )
            finally:
                time.sleep(config.delay_seconds)
    except GitLabAPIError as exc:
        LOGGER.error("Fatal GitLab API error while listing projects: %s", exc)
        return 3
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        LOGGER.error("Fatal runtime error before scan completion: %s", exc)
        return 3
    finally:
        session.close()

    if result.project_failures:
        LOGGER.warning(
            "Scan completed with %s project/token data error(s).",
            result.project_failures,
        )
    print_report(result, config)

    findings = result.expired_tokens + result.expiring_tokens
    if config.fail_on_findings and findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
