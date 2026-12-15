package laravelemail_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-email-validation"
	"github.com/bowerbird-si/laravel-go-email-validation/laravelemail"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

func TestParseModes(t *testing.T) {
	spec := " rfc, strict ,dns,spoof,filter,filter_unicode, rfc,dns"
	want := []laravelemail.Mode{
		laravelemail.ModeRFC, laravelemail.ModeStrict, laravelemail.ModeDNS,
		laravelemail.ModeSpoof, laravelemail.ModeFilter, laravelemail.ModeFilterUnicode,
	}
	if modes, err := laravelemail.ParseModes(spec); err != nil || !slices.Equal(modes, want) {
		t.Fatalf("ParseModes(%q) = %v, %v", spec, modes, err)
	}
	if modes, err := laravelemail.ParseModes(" "); err != nil || !slices.Equal(modes, want[:1]) {
		t.Fatalf("blank ParseModes = %v, %v", modes, err)
	}
	for _, spec := range []string{"rfc,unknown", "rfc,,strict"} {
		if _, err := laravelemail.ParseModes(spec); !errors.Is(err, laravelemail.ErrUnknownMode) {
			t.Errorf("ParseModes(%q) = %v", spec, err)
		}
		if _, err := laravelemail.FromSpec(spec); !errors.Is(err, laravelemail.ErrUnknownMode) {
			t.Errorf("FromSpec(%q) = %v", spec, err)
		}
	}
	check, err := laravelemail.FromSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	checkValue(t, t.Context(), check.Resolver(mailResolver()), "alice@example.com", true)
	checkValue(t, t.Context(), check.Resolver(mailResolver()), `"alice"@example.com`, false)
}

func TestFluentModes(t *testing.T) {
	ctx := t.Context()
	base := laravelemail.Rule()
	rfc := base.RFC()
	strict := rfc.Strict()
	checkValue(t, ctx, rfc, `"alice"@example.com`, true)
	checkValue(t, ctx, strict, `"alice"@example.com`, false)
	checkValue(t, ctx, base.DNS().Resolver(mailResolver()), "alice@example.com", true)
	checkValue(t, ctx, base.DNS().Resolver(emailvalidation.FakeDNSResolver{}), "alice@example.com", false)
	checkValue(t, ctx, base.Spoof(), "alаs@example.com", false)
	checkValue(t, ctx, base.Filter(), "müller@example.com", false)
	checkValue(t, ctx, base.FilterUnicode(), "müller@example.com", true)
	checkValue(t, ctx, base.Spoof().InvisibleCheck(true), "al\u200dias@example.com", false)
	checkValue(t, ctx, base.Spoof().InvisibleCheck(false), "al\u200dias@example.com", true)
	protected := base.Spoof().ConfusableTargets("m@example.com")
	checkValue(t, ctx, protected, "rn@example.com", false)
	checkValue(t, ctx, protected.ConfusableTargets(), "rn@example.com", true)
	checkValue(t, ctx, base.RFC().Strict().DNS().Spoof().Filter().FilterUnicode().Resolver(mailResolver()), "alice@example.com", true)
	checkValue(t, ctx, laravelemail.Rule("unknown"), "alice@example.com", false)

	// A second and third append to the same parent must produce independent branches.
	parent := rfc.Strict().Spoof()
	ascii := parent.Filter()
	unicode := parent.FilterUnicode()
	checkValue(t, ctx, ascii, "müller@example.com", false)
	checkValue(t, ctx, unicode, "müller@example.com", true)
}

func TestInputPrechecks(t *testing.T) {
	type namedEmail string
	check := laravelemail.Rule()
	ctx := t.Context()
	checkValue(t, ctx, check, namedEmail("alice@example.com"), true)
	for _, input := range []any{12345, true, []string{"alice@example.com"}, map[string]string{"email": "alice@example.com"}} {
		checkValue(t, ctx, check, input, false)
	}

	r := laravelemail.Rule().FilterUnicode()
	domain := strings.Repeat(strings.Repeat("a", 61)+".", 3) + "example.com"
	exact := strings.Repeat("ü", 28) + "@" + domain
	if len(exact) != 254 {
		t.Fatalf("boundary address has %d bytes", len(exact))
	}
	checkValue(t, ctx, r, exact, true)
	checkValue(t, ctx, r, "a"+exact, false)
	for _, address := range []string{
		"\"ali\r ce\"@example.com",
		"\"ali\n ce\"@example.com",
		"alice@[192.0.\r\n 2.1]",
		"alice@[IPv6:2001:db8::\n1]",
	} {
		checkValue(t, ctx, check, address, false)
	}
}

func TestStandaloneFormAndMessages(t *testing.T) {
	form := struct {
		Email any `json:"email"`
	}{}
	custom := laravelemail.Rule().Message("Please check your :attribute.")
	rules := validation.For(&form, rule.Field(&form.Email, custom).Label("email address"))
	validator := validation.Validator{Rules: rules}
	for _, test := range []struct {
		data map[string]any
		want []string
	}{
		{map[string]any{}, nil},
		{map[string]any{"email": nil}, nil},
		{map[string]any{"email": "  "}, nil},
		{map[string]any{"email": "alice@example.com"}, nil},
		{map[string]any{"email": "invalid"}, []string{"Please check your email address."}},
		{map[string]any{"email": 12345}, []string{"Please check your email address."}},
	} {
		form.Email = test.data["email"]
		problems, err := validator.Validate(t.Context(), validation.Input{Target: &form, Data: test.data})
		if err != nil || !slices.Equal(problems.Messages("email"), test.want) {
			t.Errorf("input %v: got %v, %v, want %v", test.data, problems, err, test.want)
		}
	}

	form.Email = `"alice"@example.com`
	app, err := buildApp(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	checkValue(t, app.Context(t.Context()), laravelemail.Rule(), form.Email, true)
}

func TestSpoofRuleRejectsBlankAndNUL(t *testing.T) {
	for _, address := range []string{"", " \t", "al\x00ias@example.com"} {
		checkValue(t, t.Context(), laravelemail.Rule().Spoof(), address, false)
	}
}

func TestEach(t *testing.T) {
	form := struct {
		Emails []any `json:"emails"`
	}{Emails: []any{"alice@example.com", "invalid", "bob@example.org", false}}
	problems, err := validation.Validate(t.Context(), &form,
		rule.Field(&form.Emails, rule.Each(laravelemail.Rule())))
	if err != nil || len(problems) != 2 || len(problems.Messages("emails.1")) != 1 || len(problems.Messages("emails.3")) != 1 {
		t.Fatalf("rule.Each: %v, %v", problems, err)
	}
}

func TestPackage(t *testing.T) {
	app, err := buildApp(map[string]string{
		"EMAIL_VALIDATION_MODES":           "strict, dns, dns",
		"EMAIL_VALIDATION_DNS_TIMEOUT":     "250ms",
		"EMAIL_VALIDATION_MAX_DNS_LOOKUPS": "1",
		"EMAIL_VALIDATION_INVISIBLE_CHECK": "true",
	}, laravelemail.New(func(cfg *laravelemail.Config) {
		cfg.Resolver = mailResolver()
		cfg.Message = "Check your :attribute."
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	ctx := app.Context(t.Context())
	cfg := laravelemail.ConfigFrom(ctx)
	if !slices.Equal(cfg.DefaultModes, []laravelemail.Mode{laravelemail.ModeStrict, laravelemail.ModeDNS}) ||
		cfg.DNSTimeout != 250*time.Millisecond || cfg.MaxDNSLookups != 1 || !cfg.InvisibleCheck {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	cfg.DefaultModes[0] = laravelemail.ModeSpoof
	if laravelemail.ConfigFrom(ctx).DefaultModes[0] != laravelemail.ModeStrict {
		t.Fatal("ConfigFrom returned a shared mode list")
	}
	if v := laravelemail.From(ctx); v != laravelemail.From(ctx) ||
		!v.IsValid("alice@example.com", emailvalidation.NewRFCValidation()) {
		t.Fatal("From must return the registered core validator")
	}

	checkValue(t, ctx, laravelemail.Rule(), "alice@example.com", true)
	checkValue(t, ctx, laravelemail.Rule(), "alice@mail.example.org", true) // The exact host has MX.
	checkValue(t, ctx, laravelemail.Rule(), `"alice"@example.com`, false)
	checkValue(t, ctx, laravelemail.Rule(laravelemail.ModeRFC), `"alice"@example.com`, true)
	checkValue(t, ctx, laravelemail.Rule().DNS().Resolver(emailvalidation.FakeDNSResolver{}), "alice@example.com", false)
	checkValue(t, ctx, laravelemail.Rule().Spoof(), "al\u200dias@example.com", false)
	checkValue(t, ctx, laravelemail.Rule().Spoof().InvisibleCheck(false), "al\u200dias@example.com", true)
	checkValue(t, t.Context(), laravelemail.DefaultRule(ctx), "alice@example.com", true)
	checkValue(t, t.Context(), laravelemail.DefaultRule(ctx), `"alice"@example.com`, false)

	form := struct {
		Email string `json:"email"`
	}{Email: "invalid"}
	problems, err := validation.Validate(ctx, &form, rule.Field(&form.Email, laravelemail.Rule()))
	if err != nil || !slices.Equal(problems.Messages("email"), []string{"Check your email."}) {
		t.Fatalf("configured message: %v, %v", problems, err)
	}
	problems, err = validation.Validate(ctx, &form, rule.Field(&form.Email, laravelemail.Rule().Message("")))
	if err != nil || !slices.Equal(problems.Messages("email"), []string{"The email field must be a valid email address."}) {
		t.Fatalf("empty override: %v, %v", problems, err)
	}
}

func TestInvalidConfig(t *testing.T) {
	for name, value := range map[string]string{
		"EMAIL_VALIDATION_MODES":           "unknown",
		"EMAIL_VALIDATION_DNS_TIMEOUT":     "soon",
		"EMAIL_VALIDATION_MAX_DNS_LOOKUPS": "many",
		"EMAIL_VALIDATION_INVISIBLE_CHECK": "maybe",
	} {
		if app, err := buildApp(map[string]string{name: value}, laravelemail.New()); err == nil {
			_ = app.Close()
			t.Errorf("application accepted invalid %s", name)
		} else if !strings.Contains(err.Error(), name) {
			t.Errorf("error for %s: %v", name, err)
		}
	}
	for _, configure := range []func(*laravelemail.Config){
		func(c *laravelemail.Config) { c.DNSTimeout = 0 },
		func(c *laravelemail.Config) { c.MaxDNSLookups = -1 },
		func(c *laravelemail.Config) { c.DefaultModes = []laravelemail.Mode{"unknown"} },
	} {
		if app, err := buildApp(nil, laravelemail.New(configure)); err == nil {
			_ = app.Close()
			t.Error("application accepted invalid configuration")
		}
	}
}

func TestCancellationAndDNSFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	checkValue(t, ctx, laravelemail.Rule().DNS().Resolver(mailResolver()), "alice@example.com", false)

	resolver := emailvalidation.FakeDNSResolver{
		MXErrors: map[string]error{"example.com": errors.New("internal DNS error")},
	}
	failure := checkValue(t, t.Context(), laravelemail.Rule().DNS().Resolver(resolver), "alice@example.com", false)
	if failure.Message != "" || failure.Error() != "the email rule failed" {
		t.Errorf("unexpected public DNS failure: %v", failure)
	}
}

func TestStopOnError(t *testing.T) {
	resolver := &countingResolver{FakeDNSResolver: mailResolver()}
	check := laravelemail.Rule().Strict().DNS().DNS().Resolver(resolver)
	checkValue(t, t.Context(), check.StopOnError(true), `"alice"@example.com`, false)
	if resolver.mxLookups != 0 {
		t.Fatal("DNS ran after the strict check failed")
	}
	checkValue(t, t.Context(), check.StopOnError(false), `"alice"@example.com`, false)
	if resolver.mxLookups != 1 {
		t.Fatalf("DNS ran %d times, want one", resolver.mxLookups)
	}
}

type countingResolver struct {
	emailvalidation.FakeDNSResolver
	mxLookups int
}

// LookupMX counts calls and returns the records from the fake resolver.
func (r *countingResolver) LookupMX(ctx context.Context, host string) ([]emailvalidation.MXRecord, error) {
	r.mxLookups++
	return r.FakeDNSResolver.LookupMX(ctx, host)
}

func checkValue(t *testing.T, ctx context.Context, check validation.Rule, value any, valid bool) *validation.Failure {
	t.Helper()
	err := check.Validate(ctx, validation.Field{Value: value, Present: true, Path: "email"})
	if (err == nil) != valid {
		t.Fatalf("validating %q: got %v, want valid=%t", value, err, valid)
	}
	var failure *validation.Failure
	if err != nil && (!errors.As(err, &failure) || failure.Rule != "email") {
		t.Fatalf("got %v, want an email validation failure", err)
	}
	return failure
}

func mailResolver() emailvalidation.FakeDNSResolver {
	return emailvalidation.FakeDNSResolver{MX: map[string][]emailvalidation.MXRecord{
		"example.com":      {{Host: "mx.example.com", Pref: 10}},
		"mail.example.org": {{Host: "mx.example.org", Pref: 10}},
	}}
}

func buildApp(env map[string]string, packages ...laravel.Package) (*laravel.App, error) {
	vars := map[string]string{
		"APP_ENV":          "testing",
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	}
	for name, value := range env {
		vars[name] = value
	}
	return laravel.New(laravel.Options{
		Env:      config.NewEnv(vars),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: packages,
	})
}
