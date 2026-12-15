package laravelemail_test

import (
	"context"
	"slices"
	"testing"

	"github.com/bowerbird-si/laravel-go-email-validation"
	"github.com/bowerbird-si/laravel-go-email-validation/laravelemail"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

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

func TestCookbookSignupWithFakeDNS(t *testing.T) {
	ctx := context.Background()
	resolver := emailvalidation.FakeDNSResolver{
		MX: map[string][]emailvalidation.MXRecord{
			"example.com": {{Host: "mail.example.com", Pref: 10}},
			"example.org": {{Host: ".", Pref: 0}},
		},
	}

	okForm := registerAccount{Email: "alice@example.com", resolver: resolver}
	failures, err := validation.Validate(ctx, &okForm)
	if err != nil || len(failures) != 0 {
		t.Fatalf("valid signup failed: err=%v failures=%v", err, failures)
	}

	nullMXForm := registerAccount{Email: "alice@example.org", resolver: resolver}
	failures, err = validation.Validate(ctx, &nullMXForm)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	want := []string{"The email field must be a valid email address."}
	if !slices.Equal(failures.Messages("email"), want) {
		t.Fatalf("null MX messages = %v, want %v", failures.Messages("email"), want)
	}
}

type inviteMember struct {
	Email string `json:"email"`
}

func (f *inviteMember) Rules() validation.Rules {
	check := laravelemail.Rule().
		RFC().
		Spoof().
		InvisibleCheck(true).
		ConfusableTargets("support@example.com", "billing@example.com").
		Message("That :attribute address is not permitted.")

	return validation.For(f,
		rule.Field(&f.Email, rule.Required, check),
	)
}

func TestCookbookProtectedConfusableTargets(t *testing.T) {
	ctx := context.Background()

	exact := inviteMember{Email: "support@example.com"}
	if failures, err := validation.Validate(ctx, &exact); err != nil || len(failures) != 0 {
		t.Fatalf("exact protected target rejected: err=%v failures=%v", err, failures)
	}

	for _, lookalike := range []string{
		"supp\u043ert@example.com",
		"bi11ing@example.com",
		"alice\u200b@example.com",
	} {
		form := inviteMember{Email: lookalike}
		failures, err := validation.Validate(ctx, &form)
		if err != nil {
			t.Fatalf("unexpected err for %q: %v", lookalike, err)
		}
		if got := failures.Messages("email"); len(got) != 1 || got[0] != "That email address is not permitted." {
			t.Fatalf("lookalike %q messages = %v", lookalike, got)
		}
	}
}

func TestCookbookAuditLegacyAddresses(t *testing.T) {
	validator := emailvalidation.New()
	rfc := emailvalidation.NewRFCValidation()

	var clean []string
	warned := make(map[string][]emailvalidation.WarningCode)
	rejected := make(map[string]emailvalidation.ReasonKind)

	for _, addr := range []string{
		"alice@example.com",
		`"alice"@example.com`,
		"alice@[192.0.2.1",
	} {
		res := validator.Validate(addr, rfc)
		if res.IsInvalid() {
			rejected[addr] = res.Error().Reason.Kind
			continue
		}
		if res.HasWarnings() {
			for _, w := range res.Warnings() {
				warned[addr] = append(warned[addr], w.Code)
			}
			continue
		}
		clean = append(clean, addr)
	}

	if !slices.Equal(clean, []string{"alice@example.com"}) {
		t.Fatalf("clean = %v", clean)
	}
	if !slices.Equal(warned[`"alice"@example.com`], []emailvalidation.WarningCode{emailvalidation.WarningQuotedString}) {
		t.Fatalf("warned = %v", warned)
	}
	if rejected["alice@[192.0.2.1"] != emailvalidation.ReasonKindExpectingDomainLiteralClose {
		t.Fatalf("rejected = %v", rejected)
	}
}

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

func TestCookbookSliceRecipientsWithFromSpec(t *testing.T) {
	ctx := context.Background()
	emailRule, err := laravelemail.FromSpec("rfc,strict,spoof")
	if err != nil {
		t.Fatal(err)
	}
	form := sendDigest{
		Recipients: []string{"alice@example.com", "not-an-email"},
		emailRule:  emailRule,
	}
	failures, err := validation.Validate(ctx, &form)
	if err != nil {
		t.Fatal(err)
	}
	if got := failures.Messages("recipients.1"); !slices.Equal(got, []string{"Recipient 2 must be a valid email address."}) {
		t.Fatalf("slice failure messages = %v", got)
	}
}
