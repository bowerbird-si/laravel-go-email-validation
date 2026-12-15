# Security

Understand the trust boundaries, parser limits, homograph defenses, and DNS lookup hardening enforced by `laravel-go-email-validation`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). The full threat analysis is in [`design/threat-model.md`](../design/threat-model.md).

## Trust boundaries

Every email address, message ID, and form field value passed into `emailvalidation` or `laravelemail` is treated as untrusted input. DNS responses returned by a `DNSResolver` are also untrusted. Validation discards malformed address and exchanger records and carries forward lookup failures for record types it needs.

## What the package enforces

### Parser bounds and linear-time parsing

- **Input size limit:** `DefaultMaxInputBytes` (4096 bytes) rejects oversized inputs before lexing with `ReasonKindInputTooLong` (`ErrInputTooLong`). `laravelemail.Rule` additionally enforces Laravel's 254-byte cap.
- **Iterative comment nesting limit:** RFC comment parsing is iterative (no recursion) and enforces `DefaultMaxCommentDepth` (64 levels), rejecting deeper nesting with `ReasonKindCommentDepthExceeded` (`ErrCommentDepthExceeded`).
- **No backtracking regular expressions:** Tokenization and parsing use linear-time Go code (`regexp` is used only with Go's RE2 linear-time engine on bounded domain-literal IPv4 suffixes).
- **Fuzz testing:** The Go tests run the seed corpora for parser, spoof, filter, and DNS fuzz targets.

### Line breaks and SMTP smuggling defenses

- `RFCValidation` rejects bare CR, bare LF outside obsolete domain literals, consecutive CRLF folds, trailing whitespace, NUL bytes anywhere, and any trailing bytes after a domain literal closing `]`.
- `NoRFCWarningsValidation` (`strict`) and `MessageIDValidation` reject CR, LF, and NUL upfront. Strict mode also rejects any RFC warning.
- `laravelemail.Rule` rejects CR, LF, NUL, and blank values before selecting strategies. Both PHP-style filters reject CR, LF, and NUL and enforce a 254-byte total limit.

### IDN, Punycode, and Unicode homograph defenses

- RFC and DNS validation check each IDNA label, including non-initial A-labels. A 256-byte raw label cap bounds work before Punycode encoding. Encoded DNS labels are capped at 63 bytes and domains at 253 bytes. DNS also enforces the IDNA bidi rule.
- The spoof strategy checks malformed UTF-8 and disallowed mixed scripts, including in decoded A-label domains and the corresponding decoded addresses.
- `WithInvisibleCheck(true)` rejects default-ignorable code points, including variation selectors and the combining grapheme joiner, as well as bidi controls.
- `Skeleton` follows UTS #39 Revision 30's `bidiSkeleton(LTR, X)`, using embedded Unicode 16.0.0 security tables. Normalization and bidi processing depend on the pinned Go libraries and their Unicode data versions. `WithConfusableTargets` also compares skeletons after full Unicode case folding. [UTS #39 Revision 30](https://www.unicode.org/reports/tr39/tr39-30.html#Confusable_Detection)

### DNS lookup hardening

- Single-label hosts, control characters, whitespace, invalid UTF-8, invalid IDNA hosts, and RFC 2606 / RFC 6762 reserved/private TLDs (checked case-insensitively after stripping trailing dots) are rejected before invoking the resolver.
- DNS checks the exact normalized host by default. `WithParentDomainFallback(true)` walks toward the two-label suffix only on `ReasonKindNoDNSRecord`. Null MX and lookup errors stop the walk, and the default cap is 10 candidate domains.
- `NetDNSResolver` applies a finite default lookup timeout (`DefaultDNSTimeout = 5s`) and respects caller `context.Context` deadlines and cancellation.
- RFC 7505 Null MX records (`"."` or empty target) fail closed with `ReasonKindDomainAcceptsNoMail` even when A or AAAA records exist.

### Diagnostics

Keep `InvalidEmail.Error()`, raw tokens, and warning text in private diagnostics. Use `Reason.Kind` or the individual kinds in `Reasons` in public responses and logs.

## What your application must still do

- **Use `strict` or `laravelemail.Rule` for web and mail inputs:** `RFCValidation` permits some obsolete RFC syntax with warnings. Use `laravelemail.Rule().RFC().Strict().Spoof()` (or at minimum `laravelemail.Rule()`) on untrusted user forms.
- **Confirm ownership by sending a verification link:** Syntax, spoof, and DNS checks cannot prove a mailbox exists or belongs to the user.
- **Rate-limit endpoints using `dns` mode:** Even with `DefaultMaxDNSLookups` and `DefaultDNSTimeout`, exposing unthrottled DNS lookups to anonymous traffic can add outbound resolver load. Pair `ModeDNS` with `StopOnError(true)` and request rate limits.
- **Protect high-value addresses explicitly:** Single-script homoglyphs (such as `rn` vs `m` in pure Latin) are not mixed-script spoofs. Use `WithConfusableTargets` / `AreConfusable` against your reserved or privileged address list when impersonation matters.
