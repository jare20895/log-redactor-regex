# Design Spec: log-redactor-regex

## Goal
Build a library of tested regex-based redactors for common PII and secrets in log strings.

## V1 Scope
- Email, phone, SSN, credit card, token-like string patterns
- Single-string and line-list helpers
- Configurable replacement token

## Non-Goals
- No DLP platform
- No ML detection
- No pipeline service
