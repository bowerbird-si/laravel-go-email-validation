# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-email-validation v0.2.1
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-email-validation@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-email-validation v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.1] - 2026-12-22

### Fixed

- Reject single-group IPv6 `::` compression in `FilterValidation` and `FilterUnicodeValidation`, and accept `\K` and `\ſ` quoted pairs under `FilterUnicodeValidation`, matching the synced 253 PHP 8.5 conformance fixtures (closes #6).
- Treat RFC 8375 `home.arpa` (and subdomains) as reserved in `DNSCheckValidation`, skip IP-shaped suffixes during `WithParentDomainFallback(true)` walks, and reject bare inputs without `@` before any resolver call.

### Changed

- Declared `MIT AND Unicode-3.0` in `kit.toml` and added `LICENSES/Unicode-3.0.txt` for the bundled Unicode 16.0.0 UCD and UTS #39 tables.
- Upgraded the package kit to v0.3.31 and added community support links (`SUPPORT.md` and README badge).

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-email-validation v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-email-validation@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-email-validation v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-15

Requires `go.laravel.com` v0.3.0 for the `laravelemail` adapter (Go 1.27 or newer). The root `emailvalidation` package has no Laravel framework dependency.

### Added

- Framework-free `emailvalidation` package porting `egulias/email-validator` 4.0.5: bounded RFC 5321/5322/6531 email and RFC 5322 Message-ID parsers, all 20 typed warnings, typed failure reasons, immutable validation results, and composable strategies (`RFCValidation`, `NoRFCWarningsValidation`, `MessageIDValidation`, `DNSCheckValidation`, `SpoofCheckValidation`, `MultipleValidationWithAnd`, `FilterValidation`, and `FilterUnicodeValidation`).
- Exact-host DNS validation behind a `DNSResolver` interface with IDNA 2008 + bidi normalization, RFC 7505 Null MX enforcement, strict MX/A/AAAA response checks, reserved-domain blocking, per-lookup timeouts, bounded opt-in parent-domain fallback, and fake-resolver test support.
- Unicode 16.0.0 spoof and confusable detection (UTS #39 Rev 30 scripts, script extensions, confusables, default-ignorable filtering, invisible-character checks, full case folding, and LTR bidi skeleton comparison) plus IDNA Punycode label decoding.
- `laravelemail` adapter package for Laravel for Go v0.3.0 with `Rule()` supporting `rfc`, `strict`, `dns`, `spoof`, `filter`, and `filter_unicode` modes, fail-closed blank/NUL/CR/LF and 254-byte prechecks, immutable builder options, and optional `Config` / `Package` registration.
- Full conformance verification against all 245 PHP 8.5 fixtures synced from `bowerbird-si/laravel-rust-email-validation@5236a6badf87` (`full` parity: 23 covered, 3 diverged, 0 planned), threat model (`design/threat-model.md`), five Go native fuzz targets with 81 committed seed files, and user documentation in `docs/`.
