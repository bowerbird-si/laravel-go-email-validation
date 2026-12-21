# laravel-go-email-validation

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-email-validation/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-email-validation/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-email-validation) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-email-validation/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20253%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT AND Unicode-3.0](https://img.shields.io/badge/licence-MIT%20AND%20Unicode--3.0-blue?style=flat)](#status-and-licence) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`egulias/email-validator`](https://github.com/egulias/EmailValidator): RFC email address, DNS, and Unicode spoof validation for Laravel for Go.

It ports the validation strategies and diagnostics from `egulias/email-validator` 4.0.5 and the modes of Laravel's email rule. The conformance suite uses 245 PHP-generated fixtures and verifies the deliberate differences below.

## Quick start

```shellscript
go get github.com/bowerbird-si/laravel-go-email-validation
```

```go
package laravelemail_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-email-validation/laravelemail"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

type signupForm struct {
	Email string `json:"email"`
}

// Rules defines the signup form's required email field.
func (f *signupForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Email, rule.Required, laravelemail.Rule().RFC().Spoof()))
}

func ExampleRule() {
	form := signupForm{Email: "alice@example.com"}
	failures, err := validation.Validate(context.Background(), &form)
	fmt.Println(err == nil && len(failures) == 0)

	form.Email = "invalid"
	failures, _ = validation.Validate(context.Background(), &form)
	fmt.Println(failures.Messages("email")[0])

	// Output:
	// true
	// The email field must be a valid email address.
}
```

The same example runs in CI in [`laravelemail/example_test.go`](laravelemail/example_test.go). Standalone framework-free core examples run in CI in [`example_test.go`](example_test.go).

## PHP parity

<!-- kit:parity -->
Follows [egulias/email-validator](https://github.com/egulias/EmailValidator) 4.0.5 (commit `9bef884e1227`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 26 | 22 | 4 | 0 | 253 | 2026-12-22 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-email-validation/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- RFC parsing rejects NUL throughout, validates folds before escape handling, and rejects control characters, unfolded CRLF, negative nesting depth, and comment depth above `MaxCommentDepth` inside comments. An escaped backslash followed by a closing quote is valid under RFC 5322. Strict and Message-ID validation reject all CR, LF, and NUL characters.
- The RFC parser accepts 63-byte labels at every position under RFC 1035, validates each IDNA label, and bounds raw labels before Punycode encoding.
- Both standalone filter strategies enforce a 254-byte maximum and reject ASCII control characters inside quoted local parts (standalone PHP 8.5 `FILTER_FLAG_EMAIL_UNICODE` permits up to 254 code points and quoted ASCII controls).
- DNS checks the exact normalized host by default under RFC 5321 and RFC 7505. `WithParentDomainFallback(true)` enables a bounded walk from that host toward its two-label suffix. Null MX, unusable MX RRsets, and lookup failures end the walk. Usable DNS records must pass hostname (at most one trailing root dot) or IP address validation.
- The framework-free `emailvalidation` package returns immutable results. Use `Reason.Kind` for public responses and logs. `InvalidEmail.Error()` is a private diagnostic and may include raw input tokens.
- Spoof checks decode Punycode domains before checking mixed scripts (failing closed on malformed A-labels). `Skeleton` follows UTS #39 Revision 30's LTR skeleton algorithm with embedded Unicode 16.0.0 security data. Optional checks reject default-ignorable characters and protect target addresses using full Unicode case folding.
- The adapter uses `laravelemail.Rule(...)` or `laravelemail.FromSpec(...)` with typed string form fields (`EmailLexer` is internal, and PHP `Stringable` objects and class-name custom rule parameters are omitted in favor of `emailvalidation.Validation`).
- In Go's form validator (`go.laravel.com/validation`), non-implicit rules such as `laravelemail.Rule()` are skipped on `nil` as well as missing and blank fields (`laravel-default-rejects-null`), whereas PHP Laravel rejects `null` unless `nullable` is added. Pair `laravelemail.Rule()` with `rule.Required` to reject `nil`; direct `ValidationRule.Validate` calls still fail closed on `nil`.

## Installation and configuration

See the [guide](docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-email-validation` | `go.laravel.com` v0.4.0 | v0.4.0 | v0.4.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
65 tests · 253 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-email-validation`](https://github.com/bowerbird-si/laravel-rust-email-validation): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [`egulias/email-validator`](https://github.com/egulias/EmailValidator) 4.0.5 (MIT). Unicode script and confusable tables are generated from Unicode 16.0.0 UCD and UTS #39 data files (Unicode-3.0). All third-party licence notices are preserved in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: `MIT AND Unicode-3.0`. The [MIT licence](LICENSE) covers the code. See [NOTICE](NOTICE) and [LICENSES/](LICENSES/) for bundled data.
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
