# log-redactor-regex

`log-redactor-regex` removes personal data and secrets from log text before the logs are shared, stored in a ticket, or sent to a vendor. It redacts email addresses, phone numbers, payment card numbers that pass a Luhn check, IPv4 addresses, and API keys, passwords, and tokens. Each replacement is counted by rule, so you can see what was removed.

## Safe Public Boundary

Reads a log file or standard input and writes redacted text. It makes no network requests and keeps no copy of what it removed. Redaction is best effort: it does not replace reviewing logs before sharing them.

## Install

```bash
pip install .
# or, for development
pip install -e ".[dev]"
```

Requires Python 3.11 or later. No runtime dependencies.

## Usage

```bash
log-redactor-regex app.log --out app.redacted.log
cat app.log | log-redactor-regex > redacted.log
log-redactor-regex app.log --only email --only token
```

Demo, from the project folder:

```bash
log-redactor-regex examples/app.log --out examples/app.redacted.log   # prints: redacted 8: card=1, email=1, ipv4=2, phone=2, token=2
```

`examples/app.redacted.log` is that output; a test checks it byte for byte.

## Rules

| Rule | Replaced with | Matches | Does not match |
| --- | --- | --- | --- |
| `email` | `[EMAIL]` | `ana@example.com` | — |
| `card` | `[CARD]` | 13 to 19 digits (spaces or dashes allowed) that pass the Luhn check | a mistyped card number that fails Luhn |
| `ipv4` | `[IP]` | four octets from 0 to 255 | `999.1.1.1` |
| `phone` | `[PHONE]` | 10 to 15 digits, with spaces, dots, dashes, or brackets, optionally starting with `+` or a bracketed area code: `555-123-4567.`, `(555) 123-4567`, `+44 20 7946 0958` | dates and times (`2026-10-23 10:00:01`, `23.10.2026`), dotted IP addresses, 8-digit ids |
| `token` | `[TOKEN]` (keeps the name and any `Bearer`/`Basic` scheme) | the value after a secret name and `:` or `=` (any name ending in `token`, `secret`, `password`, `passwd`, `api_key`/`apikey`/`api-key`, `access_key`, or `authorization`, such as `access_token`, `client_secret`, `x-api-key`), quoted or not; the value after `Bearer`; the value after `token`, `apikey`, or `api_key` and a space when it contains a digit; bare GitHub tokens (`ghp_...`, `github_pat_...`) and AWS access key ids (`AKIA...`, `ASIA...`) | an ordinary word after `token` (`token refreshed`), names such as `max_tokens=100` |

Rules run in the order of the table. `--only` takes the rule names. All patterns match ASCII only: digits in other scripts are not treated as numbers. No pattern crosses a line break, and text that does not match a rule is left as it is, including the line breaks.

## Known trade-offs

- A run of 10 to 15 digits is treated as a phone number, so an order number of that length is redacted too.
- When a phone number sits next to another group of digits and the run has more than 15 digits, the run is split at spaces: `call 555-123-4567 1234567` becomes `call [PHONE] 1234567`. If it is not clear where the number starts (`tel 555 123 4567 1234567`), every group that could be part of it is hidden, the neighbouring id included. A group starting with `+` or `(` always starts a new number.
- A card number that fails the Luhn check is not redacted. A typo in a real card number therefore stays in the log.
- Any value after a secret name and `:` or `=` is redacted, even when it is not a secret (`token: refreshed`).
- A secret with no recognised name in front of it and no known key format (GitHub, AWS) is not detected.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Redacted text written. |
| 2 | The input cannot be read, or the `--out` file cannot be written. |

## Non-goals

- Detecting names, addresses, or free-text personal data.
- Reversible redaction, or keeping a mapping of what was replaced.
- Changing the logs themselves in place.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

See [validation.md](validation.md) for the executed evidence, [issues.md](issues.md) for known defects, and [backlog.md](backlog.md) for planned work.
