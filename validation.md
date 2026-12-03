# Validation

Last run 2026-12-03 from a fresh copy of the project folder on Linux with Python 3.13.18, pytest 9.2.0, and Ruff 0.17.6 (in a virtualenv). A fresh virtualenv ran the non-editable `pip install .` check.

## Commands Run

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -q -e ".[dev]" && pytest -q && ruff check src tests
log-redactor-regex examples/app.log --out examples/app.redacted.log   # prints the counts on stderr
log-redactor-regex examples/app.log                                    # installed; diffed against examples/app.redacted.log
```

## Input Used

`examples/app.log`: seven lines with an email, a Luhn-valid test card number, a Luhn-invalid one, a UK phone number, a 13-digit order number, an IPv4 address, an 8-digit request id, a bearer token, an API key, and a timestamp.

## Output Produced

- `pytest -q`: `21 passed`. Tests cover each rule, the Luhn check, the phone length boundaries, the regression that the phone rule never joins lines, the IPv4 octet limits, the rule filter, clean text, stdin, `--only`, `--quiet`, a missing file, and the regressions for the bugs fixed on 2026-12-03 (below).
- `ruff check src tests`: `All checks passed!`
- The redacted example (`examples/app.redacted.log`), with the counts `redacted 8: card=1, email=1, ipv4=2, phone=2, token=2`:

```
2026-10-23T10:00:01Z INFO login ok user=[EMAIL] from [IP]
2026-10-23T10:00:02Z INFO card charged number=[CARD] amount=12.50
2026-10-23T10:00:03Z WARN card rejected number=4111 1111 1111 1112
2026-10-23T10:00:04Z INFO call back [PHONE] about order [PHONE]
2026-10-23T10:00:05Z DEBUG Authorization: Bearer [TOKEN]
2026-10-23T10:00:06Z ERROR upstream [IP] timed out, request id 20261023
2026-10-23T10:00:07Z INFO api_key=[TOKEN]
```

- The packed-install output matches the golden file.

## Bug found and fixed during validation

The first version of the phone pattern used `\s` in its character class, and `\s` matches newlines. A match could run from one line into the next, which joined the lines and corrupted the timestamps: the first run of the example produced one merged line with `[PHONE]` in place of the time. The class now allows only spaces and tabs. The regression test checks that the number of newlines is unchanged.

## Why the output is correct

- `ana@example.com` and `203.0.113.42` are replaced on line 1; `10.0.12.7` on line 6.
- The card `4111 1111 1111 1111` passes the Luhn check (the standard test number), so it becomes `[CARD]`. `4111 1111 1111 1112` fails, so it is kept, as documented.
- The amount `12.50` is not a phone number: it has four digits.
- `+44 20 7946 0958` has 12 digits and becomes `[PHONE]`. The 13-digit order number is also redacted, as the trade-off says.
- `request id 20261023` has 8 digits, below the phone threshold, so it stays.
- The counts add up to eight replacements.

## Not Verified

- Recall on real logs (the sample is synthetic).
- Non-ASCII digit scripts are deliberately not matched (all patterns use ASCII matching); a test checks that Arabic-Indic digits are left alone.

## Re-validation: restored `examples/` fixtures (2026-11-24)

The repository root `.gitignore` ignores `*.log`, so neither `examples/app.log` nor the golden
`examples/app.redacted.log` was committed, and the project had no `examples/` directory. The golden file was
restored verbatim from the output listed above. The input was rebuilt from the "Input Used" and "Why the output
is correct" notes: the same email, IPs, Luhn-valid and Luhn-invalid cards, UK phone, 13-digit order number,
8-digit request id, and a placeholder bearer token and API key (fake values, no real secrets). A new project
`.gitignore` re-includes both files, and `git check-ignore -v examples/*.log` reports only the
`!examples/app.log` and `!examples/app.redacted.log` negation rules.

```text
$ log-redactor-regex examples/app.log | diff - examples/app.redacted.log
redacted 8: card=1, email=1, ipv4=2, phone=2, token=2
(no differences)
$ .venv/bin/python -m pytest -q
11 passed in 0.03s
$ ruff check src tests      # ruff 0.16.9
All checks passed!
```

## Bugs fixed before the public release (2026-12-03)

Each of these was reproduced with the installed command first, then fixed with a regression test.

| Bug | Before | After |
| --- | --- | --- |
| Date plus hour matched as a phone number | `2026-10-23 10:00:01` became `[PHONE]:00:01` | kept; the phone rule skips dates, times, and dotted quads, and a number does not run on into a following date or time |
| IPv4 with 10+ digits counted as a phone | `192.168.100.200` became `[PHONE]` | `[IP]`; `ipv4` now runs before `phone`, and `--only phone` leaves dotted quads alone |
| Phone before a full stop missed | `call 555-123-4567.` unchanged | `call [PHONE].` |
| Bracketed area code | `(555) 123-4567` became `([PHONE]` | `[PHONE]` |
| `token` fired on words and across lines | `token refreshed` became `token [TOKEN]`; a line ending in `token` had the next line's start replaced | words are kept (a value after `token` and a space must contain a digit); separators are spaces and tabs only |
| Common secret names missed | `access_token`, `x-api-key`, `password=`, `Authorization: Basic ...`, `ghp_...`, `AKIA...` unchanged | redacted as `[TOKEN]` |
| Phone next to another digit group | `call 555-123-4567 1234567` unchanged (17 digits in one run) | `call [PHONE] 1234567`; a run over 15 digits is split at spaces and every group that could belong to a phone number is hidden |
| Unwritable `--out` | Python traceback, exit 1 | `cannot write output: ...`, exit 2 |
| `\d` matched non-ASCII digits | ten Arabic-Indic digits became `[PHONE]` | patterns use ASCII matching |

```text
$ printf '%s\n' '2026-10-23 10:00:01 INFO worker started' 'INFO client 192.168.100.200 connected' \
    'INFO please call 555-123-4567.' 'INFO token refreshed for session' \
    'INFO {"access_token": "abcdefghijklmnop"}' | log-redactor-regex
2026-10-23 10:00:01 INFO worker started
INFO client [IP] connected
INFO please call [PHONE].
INFO token refreshed for session
INFO {"access_token": "[TOKEN]"}
redacted 3: ipv4=1, phone=1, token=1
$ printf '%s\n' 'x-api-key: abcdef123456' 'password=hunter2' 'Authorization: Basic dXNlcjpwYXNzd29yZA==' \
    'deploy key AKIAIOSFODNN7EXAMPLE' '(555) 123-4567' | log-redactor-regex
x-api-key: [TOKEN]
password=[TOKEN]
Authorization: Basic [TOKEN]
deploy key [TOKEN]
[PHONE]
redacted 5: phone=1, token=4
$ printf '%s\n' 'call 555-123-4567 1234567' 'tel 555 123 4567 1234567' 'id 1234567 tel +44 20 7946 0958' | log-redactor-regex
call [PHONE] 1234567
tel [PHONE]
id 1234567 tel [PHONE]
redacted 3: phone=3
$ log-redactor-regex examples/app.log --out missing-dir/out.log; echo "exit=$?"
log-redactor-regex: cannot write output: [Errno 2] No such file or directory: 'missing-dir/out.log'
exit=2
$ log-redactor-regex examples/app.log 2>/dev/null | diff - examples/app.redacted.log && echo "(no differences)"
(no differences)
$ python3 -m venv .venv && . .venv/bin/activate && pip install -q -e ".[dev]" && pytest -q && ruff check src tests
....................                                                     [100%]
21 passed in 0.05s
All checks passed!
```

The example output and its counts are unchanged, so `examples/app.redacted.log` did not need regenerating. A
non-editable `pip install .` in a fresh virtualenv gave the same output.
