# Threat model

`laravel-go-email-validation` parses and validates untrusted email addresses and message identifiers according to RFC 5321/5322/6531, performs optional DNS mail-acceptability lookups behind a resolver interface, performs Unicode UTS #39 mixed-script and confusable spoof checks, and exposes a Laravel for Go validation rule adapter.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`Validator` options, `DNSCheckValidation` resolver, `laravelemail.Config`, `laravelemail.Rule` mode flags) | Submitted email addresses, message IDs, form values, and HTTP request fields |
| Embedded Unicode 16.0.0 UTS #39 / UCD tables (scripts, confusables, default-ignorable code points, and bidi mirroring glyphs) | DNS responses returned by resolvers (empty targets, malformed records, timeouts, SERVFAIL, NXDOMAIN, or unexpected error types) |

Adversaries:

- A remote client submitting arbitrarily large strings, deeply nested RFC comments, malformed quoted strings, bare CR/LF or folding whitespace smuggling payloads, invalid UTF-8 byte sequences, malformed domain literals, invalid Punycode/IDNA labels, or Unicode homograph / mixed-script spoofing addresses.
- A remote client submitting deeply nested subdomains or reserved/internal domains intended to trigger DNS query amplification, SSRF-like internal resolver probes, or worker thread exhaustion via slow DNS lookups.
- A misbehaving or slow upstream DNS resolver returning errors, timeouts, empty/null MX targets, or incomplete record sets.

## Assets

- Integrity of validation verdicts: invalid syntax, SMTP/header injection payloads (`\r`, `\n`, NUL), null-MX domains (RFC 7505), reserved/local domains (RFC 2606 / RFC 6762 / RFC 8375 `home.arpa`), and mixed-script/homograph spoofs must be rejected fail-closed.
- Server CPU and memory availability: input, comment nesting, raw IDNA labels, and DNS lookup budgets must bound work on untrusted addresses.
- Privacy and information hygiene: raw user email addresses, internal resolver errors, and DNS server details must not leak into public validation error messages or logs.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Memory or CPU exhaustion from oversized untrusted input | Parser strategies enforce a configurable input limit (`DefaultMaxInputBytes = 4096`) before lexing. DNS and spoof checks use the same fixed cap. Both filters and `laravelemail.Rule` cap addresses at 254 bytes. Lexing and parsing use linear-time Go code without backtracking regular expressions. | `lexer.go`, `parser.go`, `laravelemail/rule.go` |
| Stack overflow or quadratic work from deeply nested comments | Comment parsing is purely iterative (no recursion) and enforces `DefaultMaxCommentDepth = 64` (configurable via `WithMaxCommentDepth`), failing closed if comment nesting exceeds the limit. Lookahead scans for closing delimiters are linear and bounded by `MaxInputBytes`. | `parser_comment.go`, `parser.go` |
| SMTP command smuggling and header injection | RFC parsing rejects NUL throughout, validates folds before checking escapes, and rejects trailing data after a domain literal. RFC mode retains the obsolete LF-in-domain-literal warning. Strict, Message-ID validation, and the Laravel rule reject CR, LF, and NUL upfront. | `parser.go`, `parser_fws.go`, `parser_domain_literal.go`, `laravelemail/rule.go` |
| Delimiter and escape confusion | Quoted pairs are consumed together. The quoted-string parser rejects unescaped HTAB, bare CR or LF, NUL, and CRLF without following horizontal whitespace. Comment parsing rejects bare line breaks, unfolded CRLF, and excess closing parentheses as soon as the depth becomes negative. | `parser_double_quote.go`, `parser_comment.go` |
| Malformed IDNA and costly Punycode encoding | Each raw label is capped at 256 bytes before IDNA conversion. RFC and DNS check every A-label, require at most 63 encoded bytes per label and 253 per domain, and propagate invalid IDNA results. DNS applies strict UTS #46 validation with the IDNA bidi rule. | `parser_domain.go`, `dns.go` |
| Homograph and mixed-script spoofing | The spoof strategy checks the input's scripts and also checks decoded A-label domains and decoded addresses. `Skeleton` follows UTS #39 Revision 30 §4's `bidiSkeleton(LTR, X)`. The embedded tables use Unicode 16.0.0, while bidi class lookup and normalization use `golang.org/x/text` and resolved embedding levels use `github.com/go-typeset/bidi`. The library versions may carry newer Unicode data. Optional invisible checks reject default-ignorables and bidi controls. Protected targets are also compared after full case folding. | `spoof.go`, `unicode_tables.go` |
| DNS answer validation, lookup amplification, and resolver delays | Inputs without `@` or with an empty local part, local/reserved domains (including RFC 8375 `home.arpa`), and raw IP literal hosts are rejected before any resolver call. The exact normalized host is checked by default. Opt-in `WithParentDomainFallback(true)` moves toward the two-label suffix only after `ReasonKindNoDNSRecord`, stopping before IP-shaped suffixes, up to 10 candidates by default. Null MX or lookup errors stop the walk. Usable MX targets must be ASCII hostnames. A and AAAA records must contain valid unzoned addresses of the expected family. `NetDNSResolver` uses a five-second per-lookup default timeout and honors context cancellation. Tests use an offline resolver. | `dns.go`, `dns_net.go` |
| Non-string or crafted form values | Direct `laravelemail.Rule` validation rejects non-string and blank values. The framework skips missing or blank fields for this non-implicit rule. Mode parsing rejects unknown mode names. | `laravelemail/rule.go` |
| Diagnostic disclosure | The Laravel rule returns a generic validation failure. Core `InvalidEmail.Error()`, raw tokens, and warning text are private diagnostics. Use `Reason.Kind` or the individual kinds in `Reasons` for public responses and logs. | `errors.go`, `result.go`, `laravelemail/rule.go` |
| Parser panics or infinite loops on malformed UTF-8 or adversarial byte sequences | All parsers operate safely on arbitrary byte/UTF-8 slices without panics. Native Go fuzz targets exercise `RFCValidation`, `NoRFCWarningsValidation`, `MessageIDValidation`, `SpoofCheckValidation`, `FilterValidation`, `FilterUnicodeValidation`, `DNSCheckValidation` (with fake resolver), and `Skeleton` with committed seed corpora. | `fuzz_test.go`, `testdata/fuzz/` |

## Assumptions

- Applications using `DNSCheckValidation` in production supply a `context.Context` with an appropriate request deadline and configure a trusted recursive resolver (or custom `DNSResolver`).
- `RFCValidation` accepts some RFC 5322 constructs, including comments, quoted strings, address literals, and folding whitespace, with warnings. `NoRFCWarningsValidation` fails if RFC parsing emits warnings.
- `SpoofCheckValidation` detects mixed-script spoofs and provides UTS #39 confusable skeleton comparison (`AreConfusable`); single-script homoglyphs against a specific brand domain require comparing `Skeleton` values against the application's protected domain list.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all unit and PHP conformance tests, `scripts/kit ci`, and the Go native fuzz targets over their seed corpora.
