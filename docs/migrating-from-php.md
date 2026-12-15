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

## Migration traps

- **Do not branch on numeric code `137` alone:** Both `ExpectingATEXT` and `ExpectingDomainLiteralClose` have PHP code `137`. Check `result.Error().Reason.Kind` (`ReasonKindExpectingATEXT` vs `ReasonKindExpectingDomainLiteralClose`).
- **DNS errors on valid subdomain walks:** In PHP `DNSCheckValidation`, an earlier `NoDNSRecord` error on a parent domain stays attached even when a subdomain succeeds. In Go, `Result.Error()` is always `nil` whenever `Result.IsValid()` is `true`.
- **No `ext-intl` required:** `SpoofCheckValidation` embeds Unicode 16.0.0 UCD and UTS #39 tables directly and does not call ICU or cgo. Invalid UTF-8 bytes are rejected fail-closed with `ReasonKindSpoofEmail`.
- **Explicit unknown-mode errors:** PHP's `validateEmail` silently treats unrecognized parameters as `RFCValidation`. `laravelemail.ParseModes` and `FromSpec` return `ErrUnknownMode` instead.
- **Input and nesting caps:** Very large inputs (>4096 bytes) and deeply nested comments (>64 levels) fail closed with `ReasonKindInputTooLong` and `ReasonKindCommentDepthExceeded` by default.
