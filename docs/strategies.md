# Validation strategies

Choose from the six ported `egulias/email-validator` strategies and Laravel's two filter strategies, inspect warnings and typed reasons, and combine checks with `MultipleValidationWithAnd`.

## `Validator` and `Result`

`emailvalidation.New()` returns a stateless `*Validator` that is safe for concurrent use across goroutines.

- `Validate(email, strategy)` and `ValidateContext(ctx, email, strategy)` return an immutable `Result`.
- `IsValid(email, strategy)` and `IsValidContext(ctx, email, strategy)` return a boolean.
- `Result` exposes `IsValid()`, `IsInvalid()`, `Warnings()`, `HasWarnings()`, `HasWarning(code)`, `Error()`, `LocalPart()`, and `DomainPart()`.

When validation fails, `result.Error()` returns a non-nil `*InvalidEmail` with `Reason.Kind`, `Reason.Code`, `Reason.Description`, `Token`, and (for composite failures) `Reasons` and `IsMultiple`.

## RFC and strict syntax validation

- **`NewRFCValidation(opts...)`** (`Egulias\EmailValidator\Validation\RFCValidation`): validates RFC 5321/5322/6531 syntax (dot-atoms, quoted strings, comments, folding whitespace, UTF-8, IDN labels, IPv4/IPv6/generic domain literals) and collects all 20 upstream warning codes.
- **`NewNoRFCWarningsValidation(opts...)`** (`NoRFCWarningsValidation`): runs `RFCValidation` and rejects any address that emits at least one warning with `ReasonKindRFCWarnings` (code `997`).
- **`NewMessageIDValidation(opts...)`** (`MessageIDValidation`): validates RFC 5322 `msg-id` values (`id-left@id-right`), rejecting comments in `id-left` with `ReasonKindCommentsInIDRight` (code `400`).

Parser options bound untrusted input:

- `WithMaxInputBytes(n)` (default `DefaultMaxInputBytes = 4096`): fails with `ReasonKindInputTooLong` (`errors.Is(err, ErrInputTooLong)`).
- `WithMaxCommentDepth(n)` (default `DefaultMaxCommentDepth = 64`): fails with `ReasonKindCommentDepthExceeded` (`errors.Is(err, ErrCommentDepthExceeded)`).

## DNS validation (`DNSCheckValidation`)

`NewDNSCheckValidation(resolver, opts...)` checks whether the email's domain accepts mail:

1. Extracts the host after the last `@`, normalizes trailing dots and Unicode dot separators, and rejects single-label hosts and RFC 2606 / RFC 6762 reserved TLDs (`test`, `example`, `invalid`, `localhost`, `local`, `intranet`, `internal`, `private`, `corp`, `home`, `lan`) case-insensitively with `ReasonKindLocalOrReservedDomain` (code `153`) before invoking the resolver.
2. Converts non-ASCII labels to Punycode via UTS #46 (`golang.org/x/net/idna`) and validates DNS label and total length limits.
3. Walks candidate domains from the two-label suffix upward toward the full host, bounded by `WithMaxDNSLookups(n)` (default `DefaultMaxDNSLookups = 10`).
4. Queries MX, A, and AAAA records through `DNSResolver`:
   - Any RFC 7505 Null MX record (`Host == ""` or `Host == "."`) fails immediately with `ReasonKindDomainAcceptsNoMail` (code `154`) and adds `WarningNoDNSMXRecord` (code `6`) when no valid MX record is present.
   - Lookup failures on MX or A fail with `ReasonKindUnableToGetDNSRecord` (code `3`); AAAA errors are ignored when A or MX records succeed.
   - Empty MX, A, and AAAA sets fail with `ReasonKindNoDNSRecord` (code `5`).

Passing `nil` as the resolver selects `NetDNSResolver` with `DefaultDNSTimeout = 5s`. In tests, inject `FakeDNSResolver` so tests make zero network calls.

## Unicode spoof and confusable checks (`SpoofCheckValidation`)

`NewSpoofCheckValidation(opts...)` uses embedded Unicode 16.0.0 UCD `Scripts`, `ScriptExtensions`, and UTS #39 `confusables` tables (`UnicodeVersion == "16.0.0"`):

- Rejects malformed UTF-8 and disallowed mixed-script combinations with `ReasonKindSpoofEmail` (code `298`).
- Permits single-script addresses and the three UTS #39 Highly Restrictive East Asian + Latin script combinations: `{Latin, Han, Hiragana, Katakana}`, `{Latin, Han, Hangul}`, and `{Latin, Han, Bopomofo}`.
- `WithInvisibleCheck(true)` also rejects zero-width and bidirectional override formatting characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`, `U+00AD`, `U+034F`, `U+061C`).
- `WithConfusableTargets(addresses...)` rejects lookalikes whose UTS #39 skeleton matches a protected address while allowing exact matches.

Standalone helper functions expose the underlying UTS #39 primitives directly:

- `Skeleton(s string) string`: computes the UTS #39 Section 4 confusable skeleton (NFD, prototype mapping, NFD).
- `AreConfusable(a, b string) bool`: reports whether `Skeleton(a) == Skeleton(b)`.
- `DetectScripts(s string) []string`: returns resolved non-Common/non-Inherited script names.
- `HasMixedScripts(s string) bool`: reports whether `s` violates the single-script / Highly Restrictive check.

## PHP filter strategies (`FilterValidation`, `FilterUnicodeValidation`)

- **`NewFilterValidation()`**: matches PHP's `filter_var($email, FILTER_VALIDATE_EMAIL)` — ASCII dot-atom or quoted local part (up to 64 bytes, no unescaped spaces) and multi-label ASCII hostname (alphabetic TLD start) or IPv4/IPv6 domain literal, up to 320 bytes total.
- **`NewFilterUnicodeValidation()`**: matches PHP's `FILTER_VALIDATE_EMAIL` with `FILTER_FLAG_EMAIL_UNICODE` — allows valid UTF-8 runes in the local part (up to 64 code points), while still requiring an ASCII hostname or IP literal in the domain part.

## Composite validation (`MultipleValidationWithAnd`)

`NewMultipleValidationWithAnd(validations, mode...)` runs every strategy with logical AND:

- Returns `ErrEmptyValidationList` if `validations` is empty.
- `AllowAllErrors` (default): invokes every strategy, aggregates all warnings, and collects every distinct failure reason into `InvalidEmail{IsMultiple: true, Reasons: ...}` (with `Code() == 0`).
- `StopOnError`: stops at the first failing strategy without invoking later strategies (such as DNS lookups after an RFC syntax failure).

## Warning and reason reference

Both `ExpectingATEXT` and `ExpectingDomainLiteralClose` share PHP numeric code `137`. Match on `Reason.Kind` (`ReasonKindExpectingATEXT` vs `ReasonKindExpectingDomainLiteralClose`) rather than `Reason.Code` alone when branching on error causes.

| Sentinel error | When returned |
| --- | --- |
| `ErrEmptyValidationList` | `NewMultipleValidationWithAnd` called with an empty slice |
| `ErrInputTooLong` | Input exceeds `MaxInputBytes` (wrapped by `InvalidEmail.Unwrap()`) |
| `ErrCommentDepthExceeded` | Comment nesting exceeds `MaxCommentDepth` (wrapped by `InvalidEmail.Unwrap()`) |
| `ErrInvalidConfig` | Invalid strategy configuration (such as non-positive `MaxDNSLookups` or `DNSTimeout`) |
| `ErrDNSLookupFailed` | Context cancellation or deadline exceeded during DNS lookup (wrapped by `InvalidEmail.Unwrap()`) |
