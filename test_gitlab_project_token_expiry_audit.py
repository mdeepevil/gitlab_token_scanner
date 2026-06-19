from __future__ import annotations

import argparse
import io
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from unittest.mock import Mock, patch

import gitlab_project_token_expiry_audit as audit


def namespace(**overrides: object) -> argparse.Namespace:
    values = {
        "config": None,
        "gitlab_url": None,
        "gitlab_token": None,
        "threshold_days": None,
        "delay_seconds": None,
        "suffixes": None,
        "report_all": None,
        "include_no_expiry": None,
        "timeout": None,
        "verbose": None,
        "insecure": None,
        "fail_on_findings": None,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class FakeResponse:
    def __init__(
        self,
        payload: list[dict[str, object]],
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._payload = payload
        self.status_code = status_code
        self.headers = headers or {}
        self.ok = 200 <= status_code < 400

    def json(self) -> list[dict[str, object]]:
        return self._payload


class ConfigurationTests(unittest.TestCase):
    def test_precedence_and_explicit_false_cli(self) -> None:
        args = namespace(
            gitlab_url="https://cli.example/",
            report_all=False,
            threshold_days="9",
        )
        env = {
            "GITLAB_URL": "https://env.example",
            "GITLAB_ADMIN_TOKEN": "secret",
            "GITLAB_REPORT_ALL": "true",
            "GITLAB_THRESHOLD_DAYS": "10",
        }
        ini = {
            "gitlab_url": "https://ini.example",
            "gitlab_admin_token": "ini-secret",
            "threshold_days": "11",
        }
        config = audit.resolve_config(
            args, ini, env, config_path=Path("config.ini")
        )
        self.assertEqual(config.gitlab_url, "https://cli.example")
        self.assertEqual(config.gitlab_admin_token, "secret")
        self.assertEqual(config.threshold_days, 9)
        self.assertFalse(config.report_all)

    def test_invalid_values_are_rejected(self) -> None:
        args = namespace(gitlab_url="https://example", gitlab_token="secret")
        with self.assertRaises(audit.ConfigurationError):
            audit.resolve_config(args, {"suffixes": ",,,"}, {})
        with self.assertRaises(audit.ConfigurationError):
            audit.resolve_config(args, {"timeout": "0"}, {})
        with self.assertRaises(audit.ConfigurationError):
            audit.resolve_config(args, {"delay_seconds": "nan"}, {})
        with self.assertRaises(audit.ConfigurationError):
            audit.resolve_config(args, {"insecure": "perhaps"}, {})


class BehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = audit.ResolvedConfig(
            gitlab_url="https://gitlab.example.com",
            gitlab_admin_token="secret",
            threshold_days=14,
            delay_seconds=0,
            suffixes=("_preprod", "_prod"),
            report_all=False,
            include_no_expiry=True,
            timeout=30,
            verbose=False,
            insecure=False,
            fail_on_findings=False,
            config_path=Path("config.ini"),
        )

    def test_pagination_uses_x_next_page(self) -> None:
        session = Mock()
        session.get.side_effect = [
            FakeResponse([{"id": 1}], headers={"X-Next-Page": "2"}),
            FakeResponse([{"id": 2}], headers={"X-Next-Page": ""}),
        ]
        projects = list(audit.iter_projects(session, self.config))
        self.assertEqual([project["id"] for project in projects], [1, 2])
        self.assertEqual(session.get.call_args_list[1].kwargs["params"]["page"], "2")

    def test_scan_classifies_matching_tokens(self) -> None:
        tokens = [
            {"name": "old_prod", "expires_at": "2026-06-18"},
            {"name": "soon_preprod", "expires_at": "2026-06-25"},
            {"name": "later_prod", "expires_at": "2026-08-01"},
            {"name": "forever_prod", "expires_at": None},
            {"name": "ignored_dev", "expires_at": "2026-06-20"},
        ]
        with patch.object(
            audit, "iter_project_access_tokens", return_value=iter(tokens)
        ):
            rows, malformed = audit.scan_project(
                Mock(),
                self.config,
                {"id": 7, "name": "payments"},
                today=date(2026, 6, 19),
            )
        self.assertEqual(malformed, 0)
        self.assertEqual(
            [row.status for row in rows],
            ["EXPIRED", "EXPIRING", "VALID", "NO_EXPIRY"],
        )

    def test_prod_and_preprod_are_scanned_independently(self) -> None:
        tokens = [
            {
                "id": 101,
                "name": "deploy_prod",
                "expires_at": "2026-06-29",
                "revoked": False,
            },
            {
                "id": 102,
                "name": "deploy_preprod",
                "expires_at": "2026-08-18",
                "revoked": False,
            },
        ]
        with patch.object(
            audit, "iter_project_access_tokens", return_value=iter(tokens)
        ):
            rows, malformed = audit.scan_project(
                Mock(),
                self.config,
                {"id": 7, "name": "payments"},
                today=date(2026, 6, 19),
            )

        self.assertEqual(malformed, 0)
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            {row.token_name: row.days_left for row in rows},
            {"deploy_prod": 10, "deploy_preprod": 60},
        )
        self.assertEqual(
            {row.token_name: row.status for row in rows},
            {"deploy_prod": "EXPIRING", "deploy_preprod": "VALID"},
        )

    def test_revoked_and_inactive_historical_tokens_are_ignored(self) -> None:
        tokens = [
            {
                "id": 100,
                "name": "deploy_prod",
                "expires_at": "2025-07-04",
                "revoked": True,
                "active": False,
            },
            {
                "id": 102,
                "name": "deploy_preprod",
                "expires_at": "2025-07-04",
                "revoked": False,
                "active": False,
            },
            {
                "id": 101,
                "name": "deploy_prod",
                "expires_at": "2026-07-01",
                "revoked": False,
                "active": True,
            },
        ]
        with patch.object(
            audit, "iter_project_access_tokens", return_value=iter(tokens)
        ):
            rows, malformed = audit.scan_project(
                Mock(),
                self.config,
                {"id": 7, "name": "payments"},
                today=date(2026, 6, 19),
            )

        self.assertEqual(malformed, 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].token_name, "deploy_prod")
        self.assertEqual(rows[0].days_left, 12)

    def test_report_sorts_and_sanitizes(self) -> None:
        result = audit.ScanResult(
            scanned_projects=2,
            matching_tokens=4,
            expiring_tokens=2,
            expired_tokens=1,
            no_expiry_tokens=1,
            rows=[
                audit.ReportRow(2, "zeta", "soon_prod", "EXPIRING", 4),
                audit.ReportRow(1, "bad|name\n", "old|prod", "EXPIRED", -2),
                audit.ReportRow(3, "alpha", "today_prod", "EXPIRING", 0),
                audit.ReportRow(4, "tools", "forever_prod", "NO_EXPIRY", None),
            ],
        )
        output = io.StringIO()
        with redirect_stdout(output):
            audit.print_report(result, self.config)
        text = output.getvalue()
        self.assertLess(text.index("old/prod"), text.index("today_prod"))
        self.assertLess(text.index("today_prod"), text.index("soon_prod"))
        self.assertIn("bad/name  | old/prod | -2", text)
        self.assertIn("forever_prod | NO_EXPIRY", text)

    def test_retry_after_is_honored(self) -> None:
        session = Mock()
        session.get.side_effect = [
            FakeResponse([], status_code=429, headers={"Retry-After": "3"}),
            FakeResponse([{"id": 1}]),
        ]
        with patch.object(audit.time, "sleep") as sleep:
            payload, _ = audit._get_json(
                session,
                "https://gitlab.example.com/api/v4/projects",
                params={"page": 1},
                timeout=30,
            )
        self.assertEqual(payload, [{"id": 1}])
        sleep.assert_called_once_with(3.0)


if __name__ == "__main__":
    unittest.main()
