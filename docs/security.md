# Security

Understand the trust boundaries, parser limits, homograph defenses, and DNS lookup hardening enforced by `laravel-go-email-validation`.

For vulnerability reporting and supported versions, see [SECURITY.md](../SECURITY.md). The full threat analysis is in [`design/threat-model.md`](../design/threat-model.md).

## Trust boundaries

Every email address, message ID, and form field value passed into `emailvalidation` or `laravelemail` is treated as untrusted input. DNS responses returned by a `DNSResolver` are also validated defensively (empty targets, malformed labels, timeouts, and resolver errors fail closed).

## What the package enforces

### Parser bounds and linear-time parsing

- **Input size limit:** `DefaultMaxInputBytes` (4096 bytes) rejects oversized inputs before lexing with `ReasonKindInputTooLong` (`ErrInputTooLong`). `laravelemail.Rule` additionally enforces Laravel's 254-byte cap.
- **Iterative comment nesting limit:** RFC comment parsing is iterative (no recursion) and enforces `DefaultMaxCommentDepth` (64 levels), rejecting deeper nesting with `ReasonKindCommentDepthExceeded` (`ErrCommentDepthExceeded`).
- **No backtracking regular expressions:** Tokenization and parsing use linear-time Go code (`regexp` is used only with Go's RE2 linear-time engine on bounded domain-literal IPv4 suffixes).
- **Fuzz testing:** Five Go native fuzz targets (`FuzzRFCValidation`, `FuzzMessageIDValidation`, `FuzzSpoofCheckAndSkeleton`, `FuzzFilterValidation`, and `FuzzDNSCheckValidation`) run against committed seed corpora in CI.

### Line breaks and SMTP smuggling defenses

- `RFCValidation` rejects bare CR, bare LF outside obsolete domain literals, consecutive CRLF folds, trailing whitespace, NUL bytes in local parts and domain literals, and any trailing bytes after a domain literal closing `]`.
- `NoRFCWarningsValidation` (`strict`) rejects obsolete RFC 5322 constructs such as comments, quoted strings, folding whitespace, and domain literals.
- `laravelemail.Rule` explicitly rejects any `\r` or `\n` anywhere in the address (including inside quoted strings and domain literals), preventing header and SMTP command injection.

### IDN, Punycode, and Unicode homograph defenses

- Non-ASCII domain labels are checked via UTS #46 (`golang.org/x/net/idna`) against DNS label (63-byte) and domain (253-byte) bounds, and invalid `xn--` labels fail closed.
- `SpoofCheckValidation` embeds Unicode 16.0.0 `Scripts`, `ScriptExtensions`, and UTS #39 `confusables` tables (`Unicode-3.0`; see [NOTICE](../NOTICE)):
  - Malformed UTF-8 fails closed with `ReasonKindSpoofEmail`.
  - Disallowed mixed-script combinations (such as Latin + Cyrillic or Latin + Greek) are rejected, while single-script addresses and the three UTS #39 Highly Restrictive East Asian + Latin profiles remain valid.
  - `WithInvisibleCheck(true)` rejects zero-width and bidirectional override formatting characters.
  - `WithConfusableTargets(...)` and `AreConfusable` compare UTS #39 Section 4 skeletons to catch lookalikes of protected addresses.

### DNS lookup hardening

- Single-label hosts, control characters, whitespace, invalid UTF-8, invalid IDNA hosts, and RFC 2606 / RFC 6762 reserved/private TLDs (checked case-insensitively after stripping trailing dots) are rejected before invoking the resolver.
- Parent-domain walking is capped by `DefaultMaxDNSLookups` (10 candidate domains) to prevent DNS query amplification from deeply nested subdomains.
- `NetDNSResolver` applies a finite default lookup timeout (`DefaultDNSTimeout = 5s`) and respects caller `context.Context` deadlines and cancellation.
- RFC 7505 Null MX records (`"."` or empty target) fail closed with `ReasonKindDomainAcceptsNoMail` even when A or AAAA records exist.

## What your application must still do

- **Use `strict` or `laravelemail.Rule` for web and mail inputs:** Plain `RFCValidation` matches `egulias/email-validator` 4.0.5 and permits obsolete RFC 5322 syntax with warnings. Use `laravelemail.Rule().RFC().Strict().Spoof()` (or at minimum `laravelemail.Rule()`) on untrusted user forms.
- **Confirm ownership by sending a verification link:** Syntax, spoof, and DNS checks cannot prove a mailbox exists or belongs to the user.
- **Rate-limit endpoints using `dns` mode:** Even with `DefaultMaxDNSLookups` and `DefaultDNSTimeout`, exposing unthrottled DNS lookups to anonymous traffic can add outbound resolver load. Pair `ModeDNS` with `StopOnError(true)` and request rate limits.
- **Protect high-value addresses explicitly:** Single-script homoglyphs (such as `rn` vs `m` in pure Latin) are not mixed-script spoofs. Use `WithConfusableTargets` / `AreConfusable` against your reserved or privileged address list when impersonation matters.
