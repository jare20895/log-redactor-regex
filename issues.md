# Issues

- [ ] A run of 10 to 15 digits is a phone number, so order numbers, account numbers, and similar ids of that length are redacted (demonstrated: `5566778899001` becomes `[PHONE]`).
- [ ] A card number that fails the Luhn check is kept, which means a mistyped real card number is not redacted.
- [ ] When a phone number and another group of digits form one run of more than 15 digits and the boundary is unclear, every group that could belong to the number is hidden, so a neighbouring id is redacted too (demonstrated: `tel 555 123 4567 1234567` becomes `tel [PHONE]`).
- [ ] A secret is found only after a recognised name (`...token`, `...secret`, `password`, `...api_key`, `authorization`, `Bearer`, ...) or in a GitHub or AWS key format. Other bare secrets, such as Slack or Stripe keys or a random string on its own, are not detected.
- [ ] Any value after a secret name and `:` or `=` is redacted, even an ordinary word (`token: refreshed`).
- [ ] Digits are matched as ASCII only, so a phone number written in another digit script (for example Arabic-Indic digits) is not redacted.
- [ ] Names, addresses, and free text are not handled.
- [ ] Each line is scanned as text. A value split across two lines is not found.
