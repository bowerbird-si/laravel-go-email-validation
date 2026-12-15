# Laravel validation rule

Use `laravelemail` to apply Laravel's `email:rfc,strict,dns,spoof,filter,filter_unicode` validation modes to form fields and configure shared defaults.

## Mapping Laravel modes

Each PHP Laravel `email` rule parameter has a typed `Mode` constant and a fluent builder method on `laravelemail.ValidationRule`:

| PHP Laravel parameter | Go `Mode` constant | Fluent method | Underlying core strategy |
| --- | --- | --- | --- |
| `rfc` (default) | `laravelemail.ModeRFC` | `.RFC()` | `RFCValidation` |
| `strict` | `laravelemail.ModeStrict` | `.Strict()` | `NoRFCWarningsValidation` |
| `dns` | `laravelemail.ModeDNS` | `.DNS()` | `DNSCheckValidation` |
| `spoof` | `laravelemail.ModeSpoof` | `.Spoof()` | `SpoofCheckValidation` |
| `filter` | `laravelemail.ModeFilter` | `.Filter()` | `FilterValidation` |
| `filter_unicode` | `laravelemail.ModeFilterUnicode` | `.FilterUnicode()` | `FilterUnicodeValidation` |

Builder methods return immutable copies so you can derive variants from a shared base rule safely:

```go
base := laravelemail.Rule().RFC().Strict().Spoof()
asciiOnly := base.Filter()
unicodeLocal := base.FilterUnicode()
```

## Parsing comma-separated specs

Use `laravelemail.FromSpec` or `laravelemail.ParseModes` when loading modes from configuration or migrating existing rule strings:

```go
emailRule, err := laravelemail.FromSpec("rfc,strict,dns,spoof,filter")
if err != nil {
	// Unknown parameters wrap laravelemail.ErrUnknownMode.
	return err
}
```

A blank spec defaults to `ModeRFC`. Duplicate modes are deduplicated while keeping first-seen order. Unknown or empty-segment specs (such as `"rfc,,strict"` or `"rfc,unknown"`) fail with an error matching `errors.Is(err, laravelemail.ErrUnknownMode)`.

## Pre-checks and validation behaviour

Matching Laravel's `ValidatesAttributes::validateEmail`, `ValidationRule.Validate` enforces three guards before invoking the configured strategies:

1. **String-only input:** Non-string values (integers, booleans, slices, maps) fail validation. Named string types (`type Email string`) are accepted.
2. **254-byte maximum:** Any address longer than 254 bytes fails validation.
3. **No line breaks:** Any address containing `\r` or `\n` anywhere (including inside quoted local parts or domain literals) fails validation.

`ValidationRule` is a non-implicit rule. Inside `validation.Validate` / `validation.Validator`, missing, `nil`, or blank fields are skipped unless `rule.Required` is also attached. Direct calls to `ValidationRule.Validate` fail closed on `nil`, non-string, or blank inputs.

## Failure messages

When validation fails, `ValidationRule` returns `&validation.Failure{Rule: "email", Message: message}`:

- By default, `go.laravel.com/validation` renders `"The :attribute field must be a valid email address."`.
- Call `.Message("Enter a valid :attribute.")` on a rule or set `Config.Message` to override the template.
- Internal DNS errors, resolver details, and raw email inputs are never included in failure messages.

## Application configuration and `Package`

Register `laravelemail.New(...)` in `laravel.Options.Packages` to configure defaults across your application. `Register` reads `EMAIL_VALIDATION_*` environment variables first, runs your callback overrides, and validates the resulting `Config` at boot:

| Environment variable | `Config` field | Default | Description |
| --- | --- | --- | --- |
| `EMAIL_VALIDATION_MODES` | `DefaultModes` | `rfc` | Comma-separated default modes used by `laravelemail.Rule()` when no explicit modes are set |
| `EMAIL_VALIDATION_DNS_TIMEOUT` | `DNSTimeout` | `5s` | Per-lookup timeout for the default `NetDNSResolver` (must be positive) |
| `EMAIL_VALIDATION_MAX_DNS_LOOKUPS` | `MaxDNSLookups` | `10` | Maximum candidate domains checked in a DNS parent-domain walk (must be positive) |
| `EMAIL_VALIDATION_INVISIBLE_CHECK` | `InvisibleCheck` | `false` | Enables invisible and bidi-control character rejection in `spoof` mode |
| — | `Resolver` | `nil` (`NetDNSResolver`) | Custom `emailvalidation.DNSResolver` (inject `FakeDNSResolver` in tests) |
| — | `Message` | `""` (framework default) | Default validation failure message template |

Helper functions retrieve the registered state from a request or application context (falling back safely to defaults when `Package` is not registered):

- `laravelemail.From(ctx)` returns the shared `*emailvalidation.Validator`.
- `laravelemail.ConfigFrom(ctx)` returns a copy of the validated `Config`.
- `laravelemail.DefaultRule(ctx)` returns a `ValidationRule` bound to the application's configuration.
