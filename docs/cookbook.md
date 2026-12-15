# Cookbook

Complete, tested recipes for form validation with fake DNS in tests, homograph protection for reserved addresses, warning inspection on imports, and slice validation.

All four recipes are compiled and exercised in [`laravelemail/cookbook_test.go`](../laravelemail/cookbook_test.go).

## 1. Validate a signup form with RFC, spoof, and DNS checks (tested offline)

**Goal:** Enforce strict syntax, spoof prevention, and DNS mail acceptability on signup requests while keeping unit tests fast and offline with `FakeDNSResolver`.

**Setup:** Import `github.com/bowerbird-si/laravel-go-email-validation`, `github.com/bowerbird-si/laravel-go-email-validation/laravelemail`, `go.laravel.com/validation`, and `go.laravel.com/validation/rule`.

```go
type registerAccount struct {
	Email    string `json:"email"`
	resolver emailvalidation.DNSResolver
}

func (f *registerAccount) Rules() validation.Rules {
	emailRule := laravelemail.Rule().
		RFC().
		Strict().
		Spoof().
		DNS().
		StopOnError(true).
		Resolver(f.resolver)

	return validation.For(f,
		rule.Field(&f.Email, rule.Required, emailRule),
	)
}
```

In tests, supply `emailvalidation.FakeDNSResolver` on reserved domains (`example.com`, `example.org`) so no network lookups happen:

```go
resolver := emailvalidation.FakeDNSResolver{
	MX: map[string][]emailvalidation.MXRecord{
		"example.com": {{Host: "mail.example.com", Pref: 10}},
		"example.org": {{Host: ".", Pref: 0}}, // RFC 7505 Null MX
	},
}

okForm := registerAccount{Email: "alice" + "@" + "example.com", resolver: resolver}
failures, err := validation.Validate(ctx, &okForm)
// err == nil && len(failures) == 0

nullMXForm := registerAccount{Email: "alice" + "@" + "example.org", resolver: resolver}
failures, _ = validation.Validate(ctx, &nullMXForm)
// failures.Messages("email") == []string{"The email field must be a valid email address."}
```

**How it works and pitfalls:** Enabling `StopOnError(true)` skips DNS lookups whenever RFC syntax or spoof checks already fail, avoiding unnecessary resolver latency on malformed inputs. Passing `Resolver(nil)` in production falls back to the registered `laravelemail.Package` resolver or `NetDNSResolver`.

## 2. Reject lookalikes of protected addresses

**Goal:** Block registrations that visually impersonate sensitive mailbox addresses (such as `support` or `billing` on your domain) using Unicode confusables or invisible formatting characters.

**Setup:** Import `laravelemail`, `go.laravel.com/validation`, and `go.laravel.com/validation/rule`.

```go
type inviteMember struct {
	Email     string `json:"email"`
	protected []string
}

func (f *inviteMember) Rules() validation.Rules {
	check := laravelemail.Rule().
		RFC().
		Spoof().
		InvisibleCheck(true).
		ConfusableTargets(f.protected...).
		Message("That :attribute address is not permitted.")

	return validation.For(f,
		rule.Field(&f.Email, rule.Required, check),
	)
}
```

**How it works and pitfalls:** `ConfusableTargets` computes each target's UTS #39 confusable skeleton (using Unicode 16.0.0 `confusables.txt`) and rejects lookalikes (for example substituting Latin `11` for `ll` or a Cyrillic `о` for Latin `o`), while still allowing the exact target address itself. Combine with `InvisibleCheck(true)` to block zero-width joiners and bidi override characters.

## 3. Audit legacy addresses and inspect RFC warnings

**Goal:** Classify imported addresses into clean, valid-with-warnings, and invalid buckets using the framework-free core package.

**Setup:** Import `github.com/bowerbird-si/laravel-go-email-validation`.

```go
type importSummary struct {
	Clean    []string
	Warned   map[string][]emailvalidation.WarningCode
	Rejected map[string]emailvalidation.ReasonKind
}

func auditAddresses(addresses []string) importSummary {
	validator := emailvalidation.New()
	rfc := emailvalidation.NewRFCValidation()

	summary := importSummary{
		Warned:   make(map[string][]emailvalidation.WarningCode),
		Rejected: make(map[string]emailvalidation.ReasonKind),
	}
	for _, addr := range addresses {
		res := validator.Validate(addr, rfc)
		if res.IsInvalid() {
			summary.Rejected[addr] = res.Error().Reason.Kind
			continue
		}
		if res.HasWarnings() {
			for _, w := range res.Warnings() {
				summary.Warned[addr] = append(summary.Warned[addr], w.Code)
			}
			continue
		}
		summary.Clean = append(summary.Clean, addr)
	}
	return summary
}
```

**How it works and pitfalls:** `Validator.Validate` returns an immutable `Result` without mutating shared state, so you can reuse one `Validator` across worker goroutines. Branch on `res.Error().Reason.Kind` rather than numeric `Reason.Code`, because `ReasonKindExpectingATEXT` and `ReasonKindExpectingDomainLiteralClose` both carry PHP code `137`.

## 4. Validate a list of recipient emails with `rule.Each`

**Goal:** Validate every element in a slice of recipient addresses from a comma-separated mode specification loaded from configuration.

**Setup:** Import `laravelemail`, `go.laravel.com/validation`, and `go.laravel.com/validation/rule`.

```go
type sendDigest struct {
	Recipients []string `json:"recipients"`
	emailRule  laravelemail.ValidationRule
}

func (f *sendDigest) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Recipients, rule.Required, rule.Max(20),
			rule.Each(rule.Required, f.emailRule.Message("Recipient :position must be a valid email address.")),
		),
	)
}

func validateRecipients(ctx context.Context, recipients []string, modeSpec string) (validation.Errors, error) {
	emailRule, err := laravelemail.FromSpec(modeSpec)
	if err != nil {
		return nil, err
	}
	form := sendDigest{Recipients: recipients, emailRule: emailRule}
	return validation.Validate(ctx, &form)
}
```

**How it works and pitfalls:** `FromSpec` rejects unrecognized modes up front with `ErrUnknownMode` instead of silently falling back. The `:position` placeholder in `Message(...)` expands to the 1-based item index in `go.laravel.com/validation`.
