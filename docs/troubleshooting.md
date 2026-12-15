# Troubleshooting

Diagnose and fix common validation rejections, DNS lookup issues, filter mode surprises, and parser limit errors.

## `DNSCheckValidation` fails with `LocalOrReservedDomain` in tests

**Symptom:** `DNSCheckValidation` or `laravelemail.Rule().DNS()` rejects addresses on `.test`, `.example`, `.invalid`, `.localhost`, `.local`, or single-label hosts without ever calling `FakeDNSResolver`.

**Cause:** Matching `egulias/email-validator` and RFC 2606 / RFC 6762, `DNSCheckValidation` rejects single-label hosts and reserved/private TLDs (`ReservedDNSTopLevelNames`) before invoking the resolver.

**Fix:** Use RFC 2606 reserved second-level domains (`example.com`, `example.org`, `example.net`) in tests with `FakeDNSResolver`, and use `.test` or `.localhost` specifically when testing reserved-TLD rejection.

## `strict` (`NoRFCWarningsValidation`) rejects addresses that `rfc` accepts

**Symptom:** Addresses with quoted local parts, single-label domains (`localhost`), IP domain literals (`[192.0.2.1]`), or comments pass `RFCValidation` but fail `NoRFCWarningsValidation` with `ReasonKindRFCWarnings` (code `997`).

**Cause:** `NoRFCWarningsValidation` rejects any address that emits an RFC warning (`WarningQuotedString`, `WarningTLD`, `WarningAddressLiteral`, `WarningComment`, `WarningLocalTooLong`, `WarningEmailTooLong`, and others).

**Fix:** Call `ParseEmail(addr)` and inspect `result.Warnings()` to see which warning triggered the failure. Use `RFCValidation` if you intend to accept quoted strings, domain literals, or single-label domains.

## `filter_unicode` rejects an internationalized domain name

**Symptom:** `laravelemail.Rule().FilterUnicode()` or `NewFilterUnicodeValidation()` accepts a UTF-8 local part on an ASCII domain (`example.com`) but rejects a UTF-8 domain label (such as `möller.example`).

**Cause:** Matching PHP's `filter_var($email, FILTER_VALIDATE_EMAIL, FILTER_FLAG_EMAIL_UNICODE)`, `filter_unicode` allows Unicode letters and numbers in the local part (up to 64 code points) while still requiring an ASCII hostname (or Punycode `xn--...` label) in the domain part.

**Fix:** Convert non-ASCII domains to Punycode before calling `FilterUnicode`, or use `RFC` + `Spoof` instead of `FilterUnicode` when validating unencoded IDN domains.

## `RFCValidation` accepts `\r\n` inside a quoted string, but `laravelemail.Rule()` rejects it

**Symptom:** A quoted local part containing a folded `\r\n ` sequence passes `emailvalidation.NewRFCValidation()` (with `WarningQuotedString`) but fails `laravelemail.Rule()`.

**Cause:** `RFCValidation` reproduces `egulias/email-validator` 4.0.5 behaviour, while `laravelemail.Rule()` reproduces Laravel's `ValidatesAttributes::validateEmail`, which rejects any `\r` or `\n` anywhere in the address and any address over 254 bytes.

**Fix:** For web forms and SMTP header safety, keep `laravelemail.Rule()` (or combine `RFCValidation` with `NoRFCWarningsValidation`).

## `ParseModes` or `FromSpec` returns `ErrUnknownMode`

**Symptom:** `laravelemail.FromSpec("rfc,,strict")` or `FromSpec("rfc,mx")` returns an error wrapping `laravelemail.ErrUnknownMode`.

**Cause:** Only Laravel's six email parameters are valid: `rfc`, `strict`, `dns`, `spoof`, `filter`, and `filter_unicode`.

**Fix:** Remove empty comma segments and replace unsupported names (use `dns` rather than `mx`).

## `ReasonKindInputTooLong` or `ReasonKindCommentDepthExceeded`

**Symptom:** Very large inputs or deeply nested comments fail with `ErrInputTooLong` or `ErrCommentDepthExceeded`.

**Cause:** Default security limits cap input at `DefaultMaxInputBytes` (4096 bytes) and RFC comment nesting at `DefaultMaxCommentDepth` (64 levels).

**Fix:** If you have a legitimate need for larger limits in offline batch tooling, pass `WithMaxInputBytes(n)` or `WithMaxCommentDepth(n)` to `NewRFCValidation`, `NewNoRFCWarningsValidation`, or `NewMessageIDValidation`.

## `DNSCheckValidation` returns `ReasonKindUnableToGetDNSRecord`

**Symptom:** `DNSCheckValidation` fails with `ReasonKindUnableToGetDNSRecord` (code `3`), and `errors.Is(err, emailvalidation.ErrDNSLookupFailed)` is `true` on timeouts or cancellation.

**Cause:** An MX, A, or required AAAA lookup failed due to a resolver error, network outage, context cancellation, or `DNSTimeout` expiring.

**Fix:** Pass a `context.Context` with an appropriate request deadline, tune `Config.DNSTimeout` (`EMAIL_VALIDATION_DNS_TIMEOUT`), or supply a custom `DNSResolver` with retry or caching logic appropriate for your environment.
