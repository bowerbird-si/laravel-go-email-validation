# Validation strategies

Choose from the six ported `egulias/email-validator` strategies and Laravel's two filter strategies, inspect warnings and typed reasons, and combine checks with `MultipleValidationWithAnd`.

## `Validator` and `Result`

`emailvalidation.New()` returns a stateless `*Validator` that is safe for concurrent use across goroutines.

- `Validate(email, strategy)` and `ValidateContext(ctx, email, strategy)` return an immutable `Result`.
- `IsValid(email, strategy)` and `IsValidContext(ctx, email, strategy)` return a boolean.
- `Result` exposes `IsValid()`, `IsInvalid()`, `Warnings()`, `HasWarnings()`, `HasWarning(code)`, `Error()`, `LocalPart()`, and `DomainPart()`.

When validation fails, `result.Error()` returns a non-nil `*InvalidEmail` with `Reason.Kind`, `Reason.Code`, `Reason.Description`, `Token`, and (for composite failures) `Reasons` and `IsMultiple`. Use `Reason.Kind` or the individual kinds in `Reasons` for public responses and logs. `InvalidEmail.Error()` and `Token` are private diagnostics that may carry raw input.

## RFC and strict syntax validation

- **`NewRFCValidation(opts...)`** (`Egulias\EmailValidator\Validation\RFCValidation`): validates RFC 5321/5322/6531 syntax (dot-atoms, quoted strings, comments, folding whitespace, UTF-8, IDN labels, IPv4/IPv6/generic domain literals) and collects all 20 upstream warning codes.
- **`NewNoRFCWarningsValidation(opts...)`** (`NoRFCWarningsValidation`): rejects CR, LF, and NUL upfront, then requires RFC syntax without warnings. Otherwise valid input with warnings fails with `ReasonKindRFCWarnings` (code `997`).
- **`NewMessageIDValidation(opts...)`** (`MessageIDValidation`): validates RFC 5322 `msg-id` values (`id-left@id-right`), rejecting CR, LF, and NUL upfront and comments in `id-left` with `ReasonKindCommentsInIDRight` (code `400`).

RFC parsing rejects NUL anywhere and checks the contents of comments and quoted strings before accepting folds or escapes. It preserves the submitted domain in the result. Label validation treats Unicode dot separators as dots and accepts labels up to 63 ASCII bytes after IDNA conversion.

Parser options bound untrusted input.

- `WithMaxInputBytes(n)` (default `DefaultMaxInputBytes = 4096`): fails with `ReasonKindInputTooLong` (`errors.Is(err, ErrInputTooLong)`).
- `WithMaxCommentDepth(n)` (default `DefaultMaxCommentDepth = 64`): fails with `ReasonKindCommentDepthExceeded` (`errors.Is(err, ErrCommentDepthExceeded)`).

## DNS validation (`DNSCheckValidation`)

`NewDNSCheckValidation(resolver, opts...)` checks DNS records for the exact normalized host. It extracts the host after the final at sign, normalizes trailing dots and Unicode dot separators, and excludes single-label and reserved hosts. It applies UTS #46 with strict label validation, DNS length checks, and the IDNA bidi rule. Each raw label is capped at 256 bytes before conversion.

- A Null MX record (`Host == ""` or `Host == "."`) fails with `ReasonKindDomainAcceptsNoMail` (154). The result carries `WarningNoDNSMXRecord` (6) when there is no usable MX.
- MX targets must be ASCII DNS hostnames. A and AAAA records must contain valid unzoned IPv4 and IPv6 addresses, respectively.
- An MX or A lookup failure returns `ReasonKindUnableToGetDNSRecord` (3). A usable MX or A record makes an AAAA lookup unnecessary. When AAAA is needed, its lookup errors return the same failure.
- If no usable records exist, the result is `ReasonKindNoDNSRecord` (5). `WithParentDomainFallback(true)` continues only on this result. It starts at the exact host and removes one leading label per step, stopping at the two-label suffix or `WithMaxDNSLookups(n)` candidate domains (default 10).

Passing `nil` as the resolver selects `NetDNSResolver` with `DefaultDNSTimeout = 5s`. In tests, inject `FakeDNSResolver` so tests make zero network calls.

## Unicode spoof and confusable checks (`SpoofCheckValidation`)

`NewSpoofCheckValidation(opts...)` uses embedded Unicode 16.0.0 script, confusable, default-ignorable, and mirroring data (`UnicodeVersion == "16.0.0"`).

- Rejects malformed UTF-8 and disallowed mixed-script combinations with `ReasonKindSpoofEmail` (code `298`). If an A-label domain decodes successfully, the strategy also checks the decoded domain and full address.
- Permits single-script addresses and the three UTS #39 Highly Restrictive East Asian + Latin script combinations: `{Latin, Han, Hiragana, Katakana}`, `{Latin, Han, Hangul}`, and `{Latin, Han, Bopomofo}`.
- `WithInvisibleCheck(true)` rejects default-ignorable code points and explicit bidi controls, including variation selectors and the combining grapheme joiner.
- `WithConfusableTargets(addresses...)` ignores empty targets. It compares original and full-Unicode-case-folded skeletons and allows an exact match to a configured target that passes the preceding checks.

Standalone helpers expose the underlying Unicode checks.

- `Skeleton(s string) string` applies `bidiSkeleton(LTR, X)` from UTS #39 Revision 30, §4. It reorders and mirrors bidirectional text, applies canonical NFD, removes default-ignorable code points, maps confusable prototypes, and reapplies canonical NFD. The embedded tables use Unicode 16.0.0. The dependency versions supply bidi classes and normalization from `golang.org/x/text` and embedding levels from `github.com/go-typeset/bidi`. Those algorithms may use newer Unicode data. [UTS #39 Revision 30](https://www.unicode.org/reports/tr39/tr39-30.html#Confusable_Detection)
- `AreConfusable(a, b string) bool`: reports whether `Skeleton(a) == Skeleton(b)`.
- `DetectScripts(s string) []string`: returns resolved non-Common/non-Inherited script names.
- `HasMixedScripts(s string) bool`: reports whether `s` violates the single-script / Highly Restrictive check.

## PHP filter strategies (`FilterValidation`, `FilterUnicodeValidation`)

Both filters cap the total address at 254 bytes and reject ASCII control characters inside quoted local parts (aligning with Laravel's 254-byte and line-break guards; note that standalone PHP 8.5 `FILTER_FLAG_EMAIL_UNICODE` permits up to 254 code points and quoted ASCII controls). The local part is a dot-separated sequence of atoms or quoted words. An empty quoted word is allowed. Quoted ASCII content permits visible characters and escapes for printable ASCII, including space.

- `NewFilterValidation()` limits the ASCII local part to 64 bytes.
- `NewFilterUnicodeValidation()` limits the local part to 64 code points and permits Unicode letters and numbers in atoms and quoted words.

Both use a multi-label ASCII hostname with an alphabetic TLD start, or an IPv4 or IPv6 domain literal.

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
| `ErrDNSLookupFailed` | DNS lookup errors, including cancellation or deadline exceeded (wrapped by `InvalidEmail.Unwrap()`) |
