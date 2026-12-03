from log_redactor_regex.redact import luhn_ok, redact


def test_emails_ips_and_tokens_are_replaced_and_counted():
    r = redact("user=ana@example.com from 203.0.113.42 Authorization: Bearer abc.def-123456")
    assert r.text == "user=[EMAIL] from [IP] Authorization: Bearer [TOKEN]"
    assert r.counts == {"email": 1, "ipv4": 1, "token": 1}


def test_only_luhn_valid_card_numbers_are_redacted():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert redact("card 4111 1111 1111 1111").text == "card [CARD]"
    assert redact("card 4111 1111 1111 1112").text == "card 4111 1111 1111 1112"


def test_phone_numbers_need_ten_to_fifteen_digits():
    assert redact("call +44 20 7946 0958").text == "call [PHONE]"
    assert redact("request id 20261023").text == "request id 20261023"
    assert redact("dates 2026-10-23T10:00:01Z").text == "dates 2026-10-23T10:00:01Z"


def test_phone_rule_never_joins_lines():
    text = "first 2026-10-23\nsecond 555-123-4567\nthird 2026-10-24\n"
    out = redact(text).text
    assert out.count("\n") == text.count("\n")
    assert out == "first 2026-10-23\nsecond [PHONE]\nthird 2026-10-24\n"


def test_ipv4_must_be_four_valid_octets():
    assert redact("10.0.12.7").text == "[IP]"
    assert redact("999.1.1.1 and 1.2.3").text == "999.1.1.1 and 1.2.3"


def test_enabled_limits_the_rules_that_run():
    r = redact("a@b.co 10.1.1.1", enabled=("ipv4",))
    assert r.text == "a@b.co [IP]" and r.counts == {"ipv4": 1}


def test_clean_text_is_unchanged_with_no_counts():
    r = redact("INFO started worker 3 in 42 ms")
    assert r.text == "INFO started worker 3 in 42 ms" and r.total == 0


def test_timestamps_with_a_space_are_not_phone_numbers():
    line = "2026-10-23 10:00:01 INFO worker started"
    assert redact(line).text == line
    assert redact("(2026-10-23 10:00:01.123) 23.10.2026 10:00").total == 0
    assert redact("call 555-123-4567 2026-10-23 10:00:01").text == "call [PHONE] 2026-10-23 10:00:01"


def test_phone_number_next_to_another_digit_group_is_redacted():
    r = redact("call 555-123-4567 1234567")
    assert r.text == "call [PHONE] 1234567" and r.counts == {"phone": 1}
    assert redact("id 1234567 tel +1 (555) 123-4567").text == "id 1234567 tel [PHONE]"
    r = redact("from 555-123-4567 555 987 6543 ok")
    assert r.text == "from [PHONE] [PHONE] ok" and r.counts == {"phone": 2}
    assert redact("order 1234567890123 5551234").text == "order [PHONE] 5551234"
    assert redact("tel 555 123 4567 1234567").text == "tel [PHONE]"  # ambiguous: every group is hidden
    assert redact("id 1234567 tel +44 20 7946 0958").text == "id 1234567 tel [PHONE]"
    assert redact("1234567 +44 20 7946 0958").text == "1234567 [PHONE]"
    assert redact("card 4111 1111 1111 1112", enabled=("phone",)).total == 0


def test_long_ipv4_addresses_are_ips_not_phone_numbers():
    r = redact("client 192.168.100.200 connected")
    assert r.text == "client [IP] connected" and r.counts == {"ipv4": 1}
    assert redact("client 192.168.100.200", enabled=("phone",)).total == 0


def test_phone_number_before_a_full_stop_is_redacted():
    assert redact("please call 555-123-4567.").text == "please call [PHONE]."
    assert redact("call 555-123-4567. Then 555-765-4321, ok").text == "call [PHONE]. Then [PHONE], ok"


def test_bracketed_area_code_is_fully_redacted():
    assert redact("call (555) 123-4567 now").text == "call [PHONE] now"
    assert redact("call +1 (555) 123-4567").text == "call [PHONE]"


def test_only_ascii_digits_count():
    arabic_indic = "٥٥٥١٢٣٤٥٦٧"
    assert redact(f"id {arabic_indic}").total == 0


def test_token_keyword_ignores_ordinary_words_and_never_crosses_lines():
    assert redact("INFO token refreshed for session").total == 0
    text = "INFO renewing token\n2026-10-23T10:00:01Z next1234567 line\n"
    assert redact(text).text == text
    assert redact("token abc123def456").text == "token [TOKEN]"
    assert redact("max_tokens=100 token_count=5").total == 0


def test_common_secret_names_are_redacted():
    cases = {
        '{"access_token": "abcdefghijklmnop"}': '{"access_token": "[TOKEN]"}',
        "X-Api-Key: abcdef123456": "X-Api-Key: [TOKEN]",
        "password=hunter2 user=ana": "password=[TOKEN] user=ana",
        "client_secret='s3cr3t value'": "client_secret='[TOKEN]'",
        "Authorization: Basic dXNlcjpwYXNzd29yZA==": "Authorization: Basic [TOKEN]",
        "{token=abcd1234}": "{token=[TOKEN]}",
    }
    for raw, expected in cases.items():
        r = redact(raw)
        assert r.text == expected and r.counts == {"token": 1}, raw


def test_bare_github_and_aws_keys_are_redacted():
    r = redact("ghp_" + "a1" * 18 + " AKIAIOSFODNN7EXAMPLE")
    assert r.text == "[TOKEN] [TOKEN]" and r.counts == {"token": 2}
