# Getting started

Install `laravel-go-email-validation`, run a standalone RFC check with the core package, and attach `laravelemail.Rule` to a Laravel for Go form.

## Prerequisites

- Go 1.27 or newer
- Laravel for Go (`go.laravel.com` v0.4.0) if you use the `laravelemail` adapter

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-email-validation
```

## Validate directly with the core package

Import the root package when you want RFC parsing, DNS checks, or UTS #39 spoof checks without depending on `go.laravel.com`:

```go
package main

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-email-validation"
)

func main() {
	validator := emailvalidation.New()
	address := "alias" + "@" + "example.com"
	fmt.Println(validator.IsValid(address, emailvalidation.NewRFCValidation()))
}
```

`ParseEmail` returns an immutable `Result` with parsed parts, warnings, and typed failure details:

```go
quoted := `"alias` + `@` + `sample"` + `@` + `example.com`
result := emailvalidation.ParseEmail(quoted)
fmt.Println(result.LocalPart(), result.DomainPart())
fmt.Println(result.HasWarning(emailvalidation.WarningQuotedString))
```

## Validate a Laravel for Go form field

Import `laravelemail` and pass `laravelemail.Rule()` to `rule.Field`. No service provider registration is required for standalone rules:

```go
package main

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

func (f *signupForm) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, laravelemail.Rule().RFC().Spoof()),
	)
}

func main() {
	form := signupForm{Email: "alice" + "@" + "example.com"}
	failures, err := validation.Validate(context.Background(), &form)
	fmt.Println(err == nil && len(failures) == 0)
}
```

## Optional application setup

Register `laravelemail.New()` in `laravel.Options.Packages` when you want application-wide default modes, a shared DNS resolver, or `EMAIL_VALIDATION_*` environment variables:

```go
appOptions := laravel.Options{
	Packages: []laravel.Package{
		laravelemail.New(func(cfg *laravelemail.Config) {
			cfg.DefaultModes = []laravelemail.Mode{
				laravelemail.ModeRFC,
				laravelemail.ModeSpoof,
			}
		}),
	},
}
```

## Next

- Learn what each strategy checks in [Validation strategies](strategies.md).
- Configure all six Laravel email modes in [Laravel validation rule](laravel-rule.md).
- See end-to-end patterns in the [Cookbook](cookbook.md).
