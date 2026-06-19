# GitLab Project Access Token Expiry Audit

A production-ready Python 3.11+ command-line tool for auditing Project Access
Tokens across GitLab Self-Managed projects.

The script uses a GitLab administrator Personal Access Token to:

- retrieve all projects available to the administrator;
- retrieve every Project Access Token for each project;
- select tokens with configured name suffixes, such as `_preprod` and `_prod`;
- calculate the number of calendar days until each token expires;
- report expired and soon-to-expire tokens;
- optionally report valid tokens and tokens without expiration dates;
- optionally return a non-zero exit code when alert findings exist.

Only the GitLab REST API is used. The GitLab Python SDK is not required.

## Requirements

- Python 3.11 or newer
- GitLab Self-Managed
- A GitLab Personal Access Token with administrator access and sufficient
  permissions to list projects and their Project Access Tokens
- The `requests` Python package

## Files

```text
.
├── gitlab_project_token_expiry_audit.py
├── config.ini
├── requirements.txt
└── test_gitlab_project_token_expiry_audit.py
```

## Installation

Clone the repository and create a virtual environment:

### Linux and macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## GitLab administrator token

Create a Personal Access Token for a GitLab administrator with sufficient API
permissions. The token is sent to GitLab using the `PRIVATE-TOKEN` HTTP header.

Do not commit the token to source control.

The recommended approach is to provide it through the
`GITLAB_ADMIN_TOKEN` environment variable. If it is stored in `config.ini`,
protect that file with appropriate filesystem permissions and exclude it from
version control.

For example, on Linux or macOS:

```bash
chmod 600 config.ini
```

Consider committing a token-free file such as `config.ini.example` instead of a
configuration file containing credentials.

## Configuration

Configuration is resolved using the following precedence, from highest to
lowest:

```text
CLI arguments > environment variables > config.ini > built-in defaults
```

By default, the script looks for `config.ini` in the same directory as
`gitlab_project_token_expiry_audit.py`.

Use `--config` to select a different file:

```bash
python gitlab_project_token_expiry_audit.py \
  --config /etc/gitlab-token-audit/config.ini
```

If the selected configuration file does not exist, the script continues using
CLI arguments, environment variables, and built-in defaults.

### Configuration reference

| Setting | CLI argument | Environment variable | INI key | Default |
|---|---|---|---|---|
| GitLab URL | `--gitlab-url` | `GITLAB_URL` | `gitlab_url` | Required |
| GitLab admin token | `--gitlab-token` | `GITLAB_ADMIN_TOKEN` | `gitlab_admin_token` | Required |
| Expiry threshold | `--threshold-days` | `GITLAB_THRESHOLD_DAYS` | `threshold_days` | `14` |
| Delay between projects | `--delay-seconds` | `GITLAB_DELAY_SECONDS` | `delay_seconds` | `1.0` |
| Token suffixes | `--suffixes` | `GITLAB_SUFFIXES` | `suffixes` | `_preprod,_prod` |
| Report all matching tokens | `--report-all` | `GITLAB_REPORT_ALL` | `report_all` | `false` |
| Include tokens without expiry | `--include-no-expiry` | `GITLAB_INCLUDE_NO_EXPIRY` | `include_no_expiry` | `false` |
| HTTP request timeout | `--timeout` | `GITLAB_TIMEOUT` | `timeout` | `30` |
| Verbose logging | `--verbose` | `GITLAB_VERBOSE` | `verbose` | `false` |
| Disable TLS verification | `--insecure` | `GITLAB_INSECURE` | `insecure` | `false` |
| Fail when findings exist | `--fail-on-findings` | `GITLAB_FAIL_ON_FINDINGS` | `fail_on_findings` | `false` |

The timeout is measured in seconds and applies to each GitLab HTTP request. It
does not limit the total duration of the audit. Timed-out requests are retried.

Boolean environment variables and INI values accept these case-insensitive
values:

```text
true, false, yes, no, 1, 0
```

Boolean CLI options can be explicitly enabled or disabled:

```bash
--report-all
--no-report-all
--include-no-expiry
--no-include-no-expiry
```

The same positive and negative forms are available for `--verbose`,
`--insecure`, and `--fail-on-findings`.

### Configuration file

The included `config.ini` uses this structure:

```ini
[gitlab]
gitlab_url = https://gitlab.example.com
gitlab_admin_token =

[scan]
threshold_days = 14
delay_seconds = 1.0
suffixes = _preprod,_prod
report_all = false
include_no_expiry = false
timeout = 30
verbose = false
insecure = false
fail_on_findings = false
```

The following numeric restrictions apply:

- `threshold_days` must be zero or greater;
- `delay_seconds` must be zero or greater;
- `timeout` must be greater than zero;
- at least one non-empty suffix must be configured.

The GitLab URL is normalized by removing a trailing slash.

## Usage

Display command-line help:

```bash
python gitlab_project_token_expiry_audit.py --help
```

### Environment variables

Linux or macOS:

```bash
export GITLAB_URL="https://gitlab.example.com"
export GITLAB_ADMIN_TOKEN="your_admin_token"

python gitlab_project_token_expiry_audit.py \
  --threshold-days 14 \
  --delay-seconds 1 \
  --suffixes "_preprod,_prod" \
  --verbose
```

Windows PowerShell:

```powershell
$env:GITLAB_URL = "https://gitlab.example.com"
$env:GITLAB_ADMIN_TOKEN = "your_admin_token"

python .\gitlab_project_token_expiry_audit.py `
  --threshold-days 14 `
  --delay-seconds 1 `
  --suffixes "_preprod,_prod" `
  --verbose
```

### Default `config.ini`

When `config.ini` is next to the script:

```bash
python gitlab_project_token_expiry_audit.py
```

### Custom configuration file

```bash
python gitlab_project_token_expiry_audit.py \
  --config /etc/gitlab-token-audit/config.ini \
  --threshold-days 20
```

The command above reads the custom file and then overrides its threshold with
the CLI value `20`.

### Report every matching token

By default, only expired and expiring matching tokens appear in the main table.
Use `--report-all` to include valid matching tokens:

```bash
python gitlab_project_token_expiry_audit.py --report-all
```

### Include tokens without expiration

Tokens without an `expires_at` value are counted in the summary but are only
printed when `--include-no-expiry` is enabled:

```bash
python gitlab_project_token_expiry_audit.py --include-no-expiry
```

They are displayed in a separate `Tokens without expiration` section.

### Use in automation or CI

Enable `--fail-on-findings` to return exit code `1` when at least one matching
token is expired or expires within the configured threshold:

```bash
python gitlab_project_token_expiry_audit.py \
  --threshold-days 30 \
  --fail-on-findings
```

This is useful in scheduled jobs, monitoring systems, and CI pipelines.

## Token matching

Only Project Access Tokens whose names end with one of the configured suffixes
are included.

For example:

```ini
suffixes = _preprod,_prod
```

Matches:

```text
deploy_prod
automation_preprod
```

Does not match:

```text
deploy_dev
prod_deploy
deploy_PROD
```

Suffix matching is case-sensitive. Empty entries in the comma-separated suffix
list are ignored.

## Expiry classification

Expiration dates are parsed from GitLab's `expires_at` field in `YYYY-MM-DD`
format. The calculation uses the current UTC calendar date:

```text
days_left = expires_at - current UTC date
```

Tokens are classified as follows:

| Condition | Status |
|---|---|
| `days_left < 0` | `EXPIRED` |
| `0 <= days_left <= threshold_days` | `EXPIRING` |
| `days_left > threshold_days` | `VALID` |
| Missing or null `expires_at` | `NO_EXPIRY` |

A token expiring today has `0` days left and is classified as `EXPIRING`.

## Report format

Errors and diagnostic logs are written to standard error. The report is
written to standard output, making it straightforward to redirect or capture.

Example:

```text
Scanned projects: 42
Scanned matching access tokens: 8
Expiring within threshold: 2
Expired tokens: 1
Tokens without expiration: 1
Threshold days: 14

project id | project name | access token name | expire in (days)
789 | legacy-service | integration_prod | -3
456 | crm-api | robot_preprod | 0
123 | payment-service | deploy_prod | 8

Tokens without expiration:

project id | project name | access token name | expire in (days)
321 | internal-tools | automation_prod | NO_EXPIRY
```

The main report is sorted by:

1. status: `EXPIRED`, `EXPIRING`, then `VALID`;
2. days remaining, ascending;
3. project name;
4. token name.

Pipe characters and line breaks in project or token names are replaced so they
cannot corrupt the table layout.

## API behavior and resilience

The script calls these GitLab REST API endpoints:

```text
GET /api/v4/projects
GET /api/v4/projects/{project_id}/access_tokens
```

Both endpoints support complete pagination through GitLab's `X-Next-Page`
response header. Requests use a page size of 100.

The script:

- uses a persistent `requests.Session`;
- sends authentication through `PRIVATE-TOKEN`;
- ignores explicitly revoked or inactive historical tokens returned by GitLab;
- evaluates every non-revoked matching token independently, including `_prod`
  and `_preprod` tokens belonging to the same project;
- retries transient network errors;
- retries HTTP `429`, `500`, `502`, `503`, and `504` responses;
- honors `Retry-After` for HTTP `429` when GitLab supplies it;
- uses exponential backoff when no retry delay is provided;
- continues scanning other projects when one project fails;
- logs clear project-specific messages for HTTP `401`, `403`, and `404`;
- waits for `delay_seconds` after processing each project.

The administrator token is never printed in reports, errors, or verbose logs.

## TLS verification

TLS certificate verification is enabled by default.

For a temporary diagnostic against a GitLab server using an untrusted
certificate:

```bash
python gitlab_project_token_expiry_audit.py --insecure
```

This disables certificate verification and prints a security warning to
standard error. Avoid this option in production. Installing the correct CA
certificate is strongly preferred.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Scan completed and no failure condition was requested, or no alert findings were detected |
| `1` | `--fail-on-findings` was enabled and an expired or expiring matching token was found |
| `2` | Required configuration is missing or a configuration value is invalid |
| `3` | A fatal API or runtime error prevented the scan from starting or completing |

Failures for individual projects are logged and do not terminate the full
scan.

## Scheduling examples

### Cron

Run every day at 08:00 and append output to a log:

```cron
0 8 * * * cd /opt/gitlab-token-audit && /opt/gitlab-token-audit/.venv/bin/python gitlab_project_token_expiry_audit.py --fail-on-findings >> /var/log/gitlab-token-audit.log 2>&1
```

Keep credentials in a protected configuration file or load them from a secure
environment file. Do not place a plaintext token directly in the crontab.

### GitLab CI

Store `GITLAB_URL` and `GITLAB_ADMIN_TOKEN` as protected and masked CI/CD
variables:

```yaml
stages:
  - audit

project-token-expiry-audit:
  stage: audit
  image: python:3.11-slim
  script:
    - python -m pip install -r requirements.txt
    - python gitlab_project_token_expiry_audit.py --threshold-days 30 --fail-on-findings
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
```

Be aware that an administrator token has broad access. Restrict scheduled jobs
and protected variables to trusted branches and runners.

## Testing

Run the included standard-library test suite:

```bash
python -m unittest -v
```

The tests cover:

- configuration precedence;
- explicit Boolean CLI overrides;
- invalid configuration values;
- GitLab pagination;
- expiry classification;
- independent `_prod` and `_preprod` expiration calculations;
- filtering of revoked and inactive historical tokens;
- report sorting and field sanitization;
- HTTP `429` retry behavior.

The tests use mocked HTTP responses and do not require access to a GitLab
server.

## Troubleshooting

### Missing GitLab URL or token

Example:

```text
Configuration error: GitLab URL is required (--gitlab-url, GITLAB_URL, or config.ini).
```

Set the required value using a CLI argument, environment variable, or
`config.ini`. Configuration errors return exit code `2`.

### HTTP 401

The token is missing, invalid, revoked, or expired. Confirm that the configured
administrator token is current.

### HTTP 403

The token is valid but does not have sufficient permissions. Confirm that it
belongs to a GitLab administrator and has appropriate API access.

### HTTP 404 for a project

The project may have been deleted during the scan, access may have changed, or
the GitLab version may not expose the Project Access Tokens endpoint for that
project. The error is logged and remaining projects are still scanned.

### Certificate verification failure

Install or configure the correct certificate authority for the GitLab server.
`--insecure` can confirm that certificate verification is the issue, but it
should not be used as the permanent solution.

### Audit takes a long time

The total duration depends on the number of projects, pagination, API response
times, retries, and `delay_seconds`. The default one-second delay is applied
after every project. Reduce it carefully:

```bash
python gitlab_project_token_expiry_audit.py --delay-seconds 0.25
```

A smaller delay can increase load on GitLab and may trigger rate limiting.

### Request timeout

Increase the per-request timeout if the GitLab server or network is slow:

```bash
python gitlab_project_token_expiry_audit.py --timeout 60
```

## Security recommendations

- Prefer a secret manager or protected environment variable for the token.
- Never commit a real administrator token.
- Protect `config.ini` if it contains credentials.
- Limit access to CI/CD variables and runners.
- Rotate the administrator token regularly.
- Keep TLS verification enabled.
- Review audit logs for project-specific access failures.
- Use the shortest practical token lifetime and the minimum practical access
  scope for operational tokens.

## Dependency

The only third-party dependency is:

```text
requests>=2.31.0
```

All other functionality uses the Python standard library.
