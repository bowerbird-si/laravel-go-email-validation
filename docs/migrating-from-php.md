# Migrating from PHP

Map PHP `egulias/email-validator` 4.0.5 classes and Laravel's `email:...` / `Rule::email()` validation rules to `emailvalidation` and `laravelemail`.

## Core validator before and after

In PHP, `EmailValidator` stores warnings and errors on the validator instance after each `isValid` call:

```php
use Egulias\EmailValidator\EmailValidator;
use Egulias\EmailValidator\Validation\MultipleValidationWithAnd;
use Egulias\EmailValidator\Validation\RFCValidation;
use Egulias\EmailValidator\Validation\Extra\SpoofCheckValidation;

$validator = new EmailValidator();
$strategy = new MultipleValidationWithAnd([
    new RFCValidation(),
    new SpoofCheckValidation(),
]);

if (! $validator->isValid($email, $strategy)) {
    $error = $validator->getError();
}
$warnings = $validator->getWarnings();
```

In Go, `Validator.Validate` returns an immutable `Result`, so one `Validator` can be shared safely across goroutines:

```go
validator := emailvalidation.New()
strategy, err := emailvalidation.NewMultipleValidationWithAnd([]emailvalidation.Validation{
	emailvalidation.NewRFCValidation(),
	emailvalidation.NewSpoofCheckValidation(),
})
if err != nil {
	return err
}

result := validator.Validate(email, strategy)
if result.IsInvalid() {
	invalid := result.Error()
	_ = invalid.Reason.Kind
}
warnings := result.Warnings()
```

## Laravel validation rule before and after

In PHP Laravel:

```php
use Illuminate\Validation\Rule;

$request->validate([
    'email' => ['required', 'email:rfc,strict,dns,spoof,filter'],
    // or:
    'contact' => ['required', Rule::email()->rfcCompliant(strict: true)->validateMxRecord()->preventSpoofing()],
]);
```

In Laravel for Go:

```go
func (f *contactForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required,
			laravelemail.Rule().RFC().Strict().DNS().Spoof().Filter(),
		),
		rule.Field(&f.Contact, rule.Required,
			laravelemail.Rule().Strict().DNS().Spoof(),
		),
	)
}
```

Or parse a comma-separated mode string directly with `laravelemail.FromSpec("rfc,strict,dns,spoof,filter")`.

## Class and method mapping

| PHP (`egulias/email-validator` / Laravel) | Go (`emailvalidation` / `laravelemail`) |
| --- | --- |
| `EmailValidator::isValid($email, $validation)` | `validator.IsValid(email, v)` / `validator.Validate(email, v)` |
| `EmailValidator::getWarnings()` / `hasWarnings()` | `result.Warnings()` / `result.HasWarnings()` |
| `EmailValidator::getError()` | `result.Error()` (`*InvalidEmail`) |
| `EmailParser::parse()`, `getLocalPart()`, `getDomainPart()` | `emailvalidation.ParseEmail(email)` (`Result.LocalPart()`, `Result.DomainPart()`) |
| `MessageIDParser::parse()`, `getLeftPart()`, `getRightPart()` | `emailvalidation.ParseMessageID(id)` (`Result.LocalPart()`, `Result.DomainPart()`) |
| `RFCValidation` | `emailvalidation.NewRFCValidation(opts...)` |
| `NoRFCWarningsValidation` | `emailvalidation.NewNoRFCWarningsValidation(opts...)` |
| `MessageIDValidation` | `emailvalidation.NewMessageIDValidation(opts...)` |
| `DNSCheckValidation` + `DNSGetRecordWrapper` | `emailvalidation.NewDNSCheckValidation(resolver, opts...)` + `DNSResolver` |
| `SpoofCheckValidation` (PHP `intl` `Spoofchecker`) | `emailvalidation.NewSpoofCheckValidation(opts...)` (embedded Unicode 16.0.0) |
| `MultipleValidationWithAnd` (`ALLOW_ALL_ERRORS` / `STOP_ON_ERROR`) | `emailvalidation.NewMultipleValidationWithAnd(list, mode)` (`AllowAllErrors` / `StopOnError`) |
| `EmptyValidationList` exception | `emailvalidation.ErrEmptyValidationList` sentinel error |
| `FilterEmailValidation` / `FilterEmailValidation::unicode()` | `emailvalidation.NewFilterValidation()` / `NewFilterUnicodeValidation()` |
| Laravel `'email:rfc,strict,dns,spoof,filter,filter_unicode'` | `laravelemail.Rule(...)` / `laravelemail.FromSpec(...)` |

## Behavior differences

- RFC parsing rejects NUL throughout and reports malformed comment and quote sequences early. Escaped backslashes before a closing quote and 63-byte non-initial labels are valid. Strict and Message-ID validation reject CR, LF, and NUL before syntax parsing.
- DNS checks the exact normalized host first. For parent fallback, pass `WithParentDomainFallback(true)` to the core DNS strategy. The fallback checks successive parents only when there are no usable records. Null MX and lookup errors stop the walk. Successful results carry a nil error.
- The parser's lexer is internal. Use `ParseEmail` or `ParseMessageID` for parsed components and diagnostics. Laravel's PHP `Stringable` inputs and class-name custom rule parameters have no adapter equivalent. Pass a Go string value and implement `emailvalidation.Validation` for custom core strategies.
- Use `Reason.Kind` to distinguish failures that share a numeric code. For example, `ExpectingATEXT` and `ExpectingDomainLiteralClose` both use code 137. Keep `InvalidEmail.Error()` private because its output may contain raw input.
- The spoof strategy embeds Unicode 16.0.0 security data and uses Go libraries for normalization and bidi processing. It checks decoded A-label domains for mixed scripts and rejects malformed UTF-8.
- `laravelemail.ParseModes` and `FromSpec` return `ErrUnknownMode` for an unrecognized parameter. The core parser also bounds input bytes and comment nesting using configurable limits.
- `go.laravel.com/validation` skips non-implicit rules on missing, `nil`, and blank fields rather than using a separate `nullable` rule. Pair `laravelemail.Rule()` with `rule.Required` when `nil` must be rejected; direct `ValidationRule.Validate` calls still fail closed on `nil`.
