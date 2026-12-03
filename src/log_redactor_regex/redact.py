"""Redaction rules for log text. Each rule replaces a match with a fixed token and counts the replacements.

Rules are conservative: a card number needs a valid Luhn checksum, an IPv4 address must be four octets 0 to 255,
and a phone number needs at least ten digits. Redaction is best effort. It does not replace a review of the logs.

All patterns use ASCII matching, so `\\d` means 0-9 only and other digit scripts are not treated as numbers.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.ASCII)
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", re.ASCII)
# Card layouts (4-4-4-4 and similar, Amex 4-6-5) that the phone rule leaves to the card rule.
CARD_LAYOUT = re.compile(r"\d{4}(?:[ -]\d{4}){2}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5}", re.ASCII)
IPV4 = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", re.ASCII)

# The phone rule first tries shapes it must leave alone (dates with an optional time, times, dotted quads) and
# keeps them as they are; only then a phone number. Separators are spaces and tabs only: \s would match newlines
# and join separate log lines. A number does not run on across a space into a date or time, and an opening bracket
# is part of the number only around an area code, "(555) ".
_DATE = r"(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4})"
_TIME = r"\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?"
PHONE = re.compile(
    rf"(?P<keep>(?<![\d.]){_DATE}(?:[ T]{_TIME})?(?!\d)"
    rf"|(?<![\d.:]){_TIME}(?!\d)"
    r"|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])"
    r")"
    r"|(?<!\w)(?<!\d\.)(?:\+|\((?=\d{1,5}\)))?\d"
    rf"(?:[\d().-]|[ \t](?!{_DATE}(?!\d)|\d{{1,2}}:\d{{2}})){{8,}}\d(?!\w)(?!\.\d)",
    re.ASCII,
)

# Secret names: anything ending in token, secret, password, passwd, api key, access key, or authorization
# (access_token, client_secret, x-api-key, ...), followed by ':' or '=' on the same line. An auth scheme such as
# "Bearer" or "Basic" after the separator is kept; the value, quoted or not, becomes [TOKEN].
_SECRET_NAME = r"[A-Za-z0-9_-]*?(?:token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key|authorization)"
KEY_VALUE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_SECRET_NAME}[\"']?[ \t]*[:=][ \t]*(?:(?:bearer|basic|token)[ \t]+)?)"
    r"(\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s\"'&,;\[\]{}]+)",
    re.ASCII,
)
# "Bearer <value>" anywhere, and "token <value>" / "apikey <value>" when the value contains a digit, so that
# ordinary words ("token refreshed") are left alone. Spaces and tabs only, never a line break.
KEYWORD_SPACE = re.compile(
    r"(?i)\b(bearer[ \t]+|(?:token|apikey|api_key)[ \t]+(?=[A-Za-z._~+/=-]*\d))([A-Za-z0-9._~+/=-]{8,})",
    re.ASCII,
)
# Well-known key formats that need no keyword: GitHub tokens and AWS access key ids.
BARE_KEY = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}|(?:AKIA|ASIA)[A-Z0-9]{16})\b", re.ASCII
)


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _digits(text: str) -> str:
    return re.sub(r"[^0-9]", "", text)


def _card(match: re.Match[str]) -> str:
    digits = _digits(match.group(0))
    if 13 <= len(digits) <= 19 and luhn_ok(digits):
        return "[CARD]"
    return match.group(0)


def _phone(match: re.Match[str]) -> str | tuple[str, int]:
    run = match.group(0)
    if match.group("keep") is not None:
        return run
    if len(_digits(run)) <= 15:
        return "[PHONE]" if len(_digits(run)) >= 10 else run
    if CARD_LAYOUT.fullmatch(run):
        return run  # laid out like a card number; the card rule already judged it (a Luhn failure is kept)
    return _split_phone_run(run)


def _split_phone_run(run: str) -> tuple[str, int]:
    """Redact a run of digit groups with more than 15 digits: a phone number next to another group on the line.

    Every group that is part of some window of consecutive groups holding 10 to 15 digits is hidden, so no digit of
    a possible phone number stays visible; a group that starts with `+` or `(` always starts a new number. Hidden
    groups are split, from the left, into the shortest windows that reach 10 digits, one `[PHONE]` each.
    """
    parts = re.split(r"([ \t]+)", run)
    groups, seps = parts[0::2], parts[1::2]
    n = len(groups)
    digits = [len(_digits(g)) for g in groups]
    starts_number = [g.startswith(("+", "(")) for g in groups]

    def window_end(start: int) -> int | None:
        total = 0
        for end in range(start, n):
            if end > start and starts_number[end]:
                return None
            total += digits[end]
            if total > 15:
                return None
            if total >= 10:
                return end
        return None

    covered = [False] * n
    for start in range(n):
        total = 0
        for end in range(start, n):
            if end > start and starts_number[end]:
                break
            total += digits[end]
            if total > 15:
                break
            if total >= 10:
                covered[start : end + 1] = [True] * (end + 1 - start)

    segment: list[int | None] = [None] * n
    hits = 0
    k = 0
    while k < n:
        end = window_end(k) if covered[k] else None
        if end is not None:
            hits += 1
            segment[k : end + 1] = [hits] * (end + 1 - k)
            k = end + 1
            continue
        if covered[k]:  # left over after the previous window: hide it with that window
            if k == 0 or segment[k - 1] is None:
                hits += 1
            segment[k] = hits
        k += 1

    out: list[str] = []
    for k in range(n):
        if segment[k] is None or k == 0 or segment[k - 1] != segment[k]:
            out.append(groups[k] if segment[k] is None else "[PHONE]")
        if k < n - 1 and (segment[k] is None or segment[k + 1] != segment[k]):
            out.append(seps[k])
    return "".join(out), hits


def _secret(match: re.Match[str]) -> str:
    value = match.group(2)
    if value[0] in "\"'":
        return f"{match.group(1)}{value[0]}[TOKEN]{value[0]}"
    return f"{match.group(1)}[TOKEN]"


# A callable replacement returns the new text, or the new text and the number of values it replaced.
Replacement = Callable[[re.Match[str]], str | tuple[str, int]] | str

# A rule name may appear more than once; its patterns run in this order and share one count.
RULES: list[tuple[str, re.Pattern[str], Replacement]] = [
    ("email", EMAIL, "[EMAIL]"),
    ("card", CARD, _card),
    ("ipv4", IPV4, "[IP]"),
    ("phone", PHONE, _phone),
    ("token", KEY_VALUE, _secret),
    ("token", KEYWORD_SPACE, _secret),
    ("token", BARE_KEY, "[TOKEN]"),
]
RULE_NAMES: tuple[str, ...] = tuple(dict.fromkeys(name for name, _, _ in RULES))


@dataclass
class Result:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact(text: str, enabled: tuple[str, ...] | None = None) -> Result:
    """Redact `text`. `enabled` limits the rules that run (default: all)."""
    counts: dict[str, int] = {}
    out = text
    for name, pattern, replacement in RULES:
        if enabled is not None and name not in enabled:
            continue
        hits = 0

        def substitute(match: re.Match[str], replacement=replacement) -> str:
            nonlocal hits
            result = replacement(match) if callable(replacement) else replacement
            if isinstance(result, tuple):
                result, count = result
                hits += count
            elif result != match.group(0):
                hits += 1
            return result

        out = pattern.sub(substitute, out)
        if hits:
            counts[name] = counts.get(name, 0) + hits
    return Result(out, counts)
