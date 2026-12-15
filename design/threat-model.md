# Threat model

`laravel-go-email-validation` parses and validates untrusted email addresses and message identifiers according to RFC 5321/5322/6531, performs optional DNS mail-acceptability lookups behind a resolver interface, performs Unicode UTS #39 mixed-script and confusable spoof checks, and exposes a Laravel for Go validation rule adapter.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`Validator` options, `DNSCheckValidation` resolver, `laravelemail.Config`, `laravelemail.Rule` mode flags) | Submitted email addresses, message IDs, form values, and HTTP request fields |
| Embedded Unicode 16.0.0 UTS #39 / UCD tables (`Scripts`, `ScriptExtensions`, `confusables`) | DNS responses returned by resolvers (empty targets, malformed records, timeouts, SERVFAIL, NXDOMAIN, or unexpected error types) |

Adversaries:

- A remote client submitting arbitrarily large strings, deeply nested RFC comments, malformed quoted strings, bare CR/LF or folding whitespace smuggling payloads, invalid UTF-8 byte sequences, malformed domain literals, invalid Punycode/IDNA labels, or Unicode homograph / mixed-script spoofing addresses.
- A remote client submitting deeply nested subdomains or reserved/internal domains intended to trigger DNS query amplification, SSRF-like internal resolver probes, or worker thread exhaustion via slow DNS lookups.
- A misbehaving or slow upstream DNS resolver returning errors, timeouts, empty/null MX targets, or incomplete record sets.

## Assets

- Integrity of validation verdicts: invalid syntax, SMTP/header injection payloads (`\r`, `\n`, NUL), null-MX domains (RFC 7505), reserved/local domains (RFC 2606 / RFC 6762), and mixed-script/homograph spoofs must be rejected fail-closed.
- Server CPU and memory availability: parsing and spoof checking must run in bounded linear time and bounded memory without unbounded recursion, catastrophic regex backtracking, or DNS query amplification.
- Privacy and information hygiene: raw user email addresses, internal resolver errors, and DNS server details must not leak into public validation error messages or logs.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Memory or CPU exhaustion from oversized untrusted input | `Validator` and parser strategies enforce a configurable maximum input byte length (`DefaultMaxInputBytes = 4096`), rejecting oversized strings before lexing. `laravelemail.Rule` additionally enforces Laravel's 254-byte maximum. Lexing and parsing use linear-time Go code without backtracking regular expressions. | `lexer.go`, `parser.go`, `laravelemail/rule.go` |
| Stack overflow or quadratic work from deeply nested comments | Comment parsing is purely iterative (no recursion) and enforces `DefaultMaxCommentDepth = 64` (configurable via `WithMaxCommentDepth`), failing closed if comment nesting exceeds the limit. Lookahead scans for closing delimiters are linear and bounded by `MaxInputBytes`. | `parser_comment.go`, `parser.go` |
| SMTP command smuggling and header injection via CRLF, bare CR/LF, FWS, or trailing bytes after domain literals | `RFCValidation` rejects bare CR (`ReasonCRNoLF`), bare LF (`ReasonExpectingCTEXT`), consecutive CRLFs (`ReasonCRLFX2`), trailing whitespace/CRLF (`ReasonCRLFAtTheEnd`), NUL bytes, and any trailing bytes after a closing domain-literal bracket `]`. `laravelemail.Rule` additionally rejects any `\r` or `\n` anywhere in the submitted value (including inside quoted strings or domain literals), matching Laravel's `validateEmail`. | `parser_fws.go`, `parser_domain_literal.go`, `parser_double_quote.go`, `laravelemail/rule.go` |
| Quoted string escape confusion and unclosed quotes | `DoubleQuote` parser rejects unclosed quotes (`ReasonUnclosedQuotedString`), unescaped control characters (`NUL`, `CR`, `LF`, `HTAB`), adjacent unquoted atoms (`ReasonExpectingATEXT`), and non-`@` characters following the closing quote. | `parser_double_quote.go` |
| IDN / Punycode label spoofing, malformed `xn--` labels, and length bypasses | Non-ASCII domain labels are converted using `golang.org/x/net/idna` (UTS #46). Labels exceeding 63 ASCII bytes after Punycode conversion fail with `ReasonLabelTooLong`; total domains exceeding 253 bytes fail with `ReasonDomainTooLong`. Invalid IDNA/Punycode conversions fail closed before DNS lookup. | `parser_domain.go`, `dns.go` |
| Homograph and mixed-script spoofing | `SpoofCheckValidation` implements UTS #39 Section 5.1/5.2 mixed-script detection over Unicode 16.0.0 `Scripts` + `ScriptExtensions` tables (rejecting disallowed script mixes such as Latin + Cyrillic or Latin + Greek while permitting single-script and the three UTS #39 East Asian + Latin profiles). `Skeleton` and `AreConfusable` implement the UTS #39 Section 4 confusable skeleton algorithm (NFD + `confusables.txt` prototype mapping + NFD). Optional invisible/bidi-control checking detects zero-width and bidirectional override characters. | `spoof.go`, `unicode_tables.go` |
| DNS lookup amplification, internal/reserved domain probing, and hung worker goroutines | `DNSCheckValidation` rejects single-label hosts and reserved/private TLDs (RFC 2606 + RFC 6762, checked case-insensitively after stripping trailing dots), control characters, whitespace, and invalid IDNA hosts before invoking the resolver. Parent-domain walking is bounded by a maximum label/lookup cap (`DefaultMaxDNSLookups = 10`) and respects `context.Context` cancellation/deadlines. `NetDNSResolver` applies a finite default lookup timeout (5 seconds). Null MX records (`"."` or empty target, RFC 7505) always fail with `ReasonDomainAcceptsNoMail` even if A/AAAA records exist. Tests run exclusively against a fake resolver with reserved domains and zero network calls. | `dns.go`, `dns_net.go` |
| Non-string or crafted form values in HTTP validation | `laravelemail.Rule` accepts only string values (skipping empty/nil values per Laravel non-implicit rule semantics when paired with optional fields, and failing non-string types cleanly without panicking). Unknown mode specifications are rejected explicitly when parsing mode specs. | `laravelemail/rule.go` |
| Parser panics or infinite loops on malformed UTF-8 or adversarial byte sequences | All parsers operate safely on arbitrary byte/UTF-8 slices without panics. Native Go fuzz targets exercise `RFCValidation`, `NoRFCWarningsValidation`, `MessageIDValidation`, `SpoofCheckValidation`, `FilterValidation`, `FilterUnicodeValidation`, `DNSCheckValidation` (with fake resolver), and `Skeleton` with committed seed corpora. | `fuzz_test.go`, `testdata/fuzz/` |

## Assumptions

- Applications using `DNSCheckValidation` in production supply a `context.Context` with an appropriate request deadline and configure a trusted recursive resolver (or custom `DNSResolver`).
- `RFCValidation` mirrors `egulias/email-validator` 4.0.5 semantics, including accepting certain RFC 5322 constructs (comments, quoted strings, address literals, FWS) with warnings; applications that do not want obsolete RFC constructs should use `NoRFCWarningsValidation` (`strict`) and/or `laravelemail.Rule` (which rejects `\r`/`\n` and >254 bytes).
- `SpoofCheckValidation` detects mixed-script spoofs and provides UTS #39 confusable skeleton comparison (`AreConfusable`); single-script homoglyphs against a specific brand domain require comparing `Skeleton` values against the application's protected domain list.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all unit and PHP conformance tests, `scripts/kit ci`, and the Go native fuzz targets over their seed corpora.
