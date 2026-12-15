package emailvalidation_test

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-email-validation"
)

func FuzzRFCValidation(f *testing.F) {
	seeds := []string{
		"",
		"alice@example.com",
		"\"user name\"@example.com",
		"\"user\\\"name\"@example.com",
		"\"user\r\n name\"@example.com",
		"\"user\\\\\"@example.com",
		"alice(comment)@example.com",
		"alice((nested))@example.com",
		"alice@sub(comment).example.com",
		"alice@[192.0.2.1]",
		"alice@[IPv6:2001:db8::1]",
		"alice@[IPv6:2001:db8::192.0.2.1]",
		"alice@[192.0.2.1]extra",
		"alice@[\n192.0.2.1]",
		"alice\r\n @example.com",
		"alice@\r\n\texample.com",
		"müller@möller.example.com",
		"инфо@пример.example.org",
		strings.Repeat("(", 80) + strings.Repeat(")", 80) + "@example.com",
		strings.Repeat("a", 5000) + "@example.com",
		"\x80\x81@\x82\x83.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	v := emailvalidation.New()
	rfc := emailvalidation.NewRFCValidation()
	strict := emailvalidation.NewNoRFCWarningsValidation()

	f.Fuzz(func(t *testing.T, input string) {
		rfcRes := v.Validate(input, rfc)
		if rfcRes.IsValid() == rfcRes.IsInvalid() {
			t.Fatalf("inconsistent IsValid/IsInvalid for %q", input)
		}
		if rfcRes.IsValid() != (rfcRes.Error() == nil) {
			t.Fatalf("inconsistent Error() for %q: valid=%v err=%v", input, rfcRes.IsValid(), rfcRes.Error())
		}
		if len(input) > emailvalidation.DefaultMaxInputBytes && rfcRes.IsValid() {
			t.Fatalf("oversized input (%d bytes) accepted", len(input))
		}

		strictRes := v.Validate(input, strict)
		if strictRes.IsValid() && strings.ContainsAny(input, "\r\n\x00") {
			t.Fatalf("strict accepted CR/LF/NUL in %q", input)
		}
		if rfcRes.IsInvalid() && strictRes.IsValid() {
			t.Fatalf("strict accepted RFC-invalid input %q", input)
		}
		if rfcRes.IsValid() && rfcRes.HasWarnings() && strictRes.IsValid() {
			t.Fatalf("strict accepted input %q with RFC warnings %v", input, rfcRes.Warnings())
		}
	})
}

func FuzzMessageIDValidation(f *testing.F) {
	seeds := []string{
		"",
		"msg-123@example.com",
		"a@b.c+&%$.example.org",
		"alice(comment)@example.com",
		"alice@[192.0.2.1]",
		"\r\nFWS@example.com",
		strings.Repeat("(", 70) + strings.Repeat(")", 70) + "@example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	v := emailvalidation.New()
	msgID := emailvalidation.NewMessageIDValidation()

	f.Fuzz(func(t *testing.T, input string) {
		res := v.Validate(input, msgID)
		if res.IsValid() != (res.Error() == nil) {
			t.Fatalf("inconsistent result for %q: valid=%v err=%v", input, res.IsValid(), res.Error())
		}
		if len(input) > emailvalidation.DefaultMaxInputBytes && res.IsValid() {
			t.Fatalf("oversized message ID (%d bytes) accepted", len(input))
		}
		if res.IsValid() && strings.ContainsAny(input, "\r\n\x00") {
			t.Fatalf("message ID accepted CR/LF/NUL in %q", input)
		}
	})
}

func FuzzSpoofCheckAndSkeleton(f *testing.F) {
	seeds := []string{
		"",
		"alice@example.com",
		"p\u0430ypal@example.com",
		"Кириллица@Кириллица",
		"latin漢字ひらがなカタカナ@example.com",
		"latin漢字조선말@example.com",
		"latin漢字ㄅㄆㄇㄈ@example.com",
		"ひらがな조선말@example.com",
		"alice\u200b@example.com",
		"alice\u202e@example.com",
		"a" + strings.Repeat("\u0301", 40) + "@example.com",
		"\xff\xfe@example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	v := emailvalidation.New()
	spoof := emailvalidation.NewSpoofCheckValidation()
	invisibleOnly := emailvalidation.NewSpoofCheckValidation(emailvalidation.WithInvisibleCheck(true))

	f.Fuzz(func(t *testing.T, input string) {
		res := v.Validate(input, spoof)
		if !utf8.ValidString(input) && res.IsValid() {
			t.Fatalf("SpoofCheckValidation accepted invalid UTF-8 %q", input)
		}
		if len(input) > emailvalidation.DefaultMaxInputBytes && res.IsValid() {
			t.Fatalf("SpoofCheckValidation accepted oversized input (%d bytes)", len(input))
		}

		if len(input) <= 512 && utf8.ValidString(input) {
			skel := emailvalidation.Skeleton(input)
			if !emailvalidation.AreConfusable(input, input) {
				t.Fatalf("AreConfusable reflexive property failed for %q", input)
			}
			// A leading variation selector has no preceding base whose bidi
			// resolution it could inherit.
			withSelector := "\ufe0f" + input
			if got := emailvalidation.Skeleton(withSelector); got != skel {
				t.Fatalf("leading variation selector changed skeleton for %q: got %q, want %q", input, got, skel)
			}
			if v.Validate(withSelector, invisibleOnly).IsValid() {
				t.Fatalf("invisible check accepted variation selector in %q", withSelector)
			}
			_ = emailvalidation.DetectScripts(input)
			_ = emailvalidation.HasMixedScripts(input)
		}
	})
}

func FuzzFilterValidation(f *testing.F) {
	seeds := []string{
		"",
		"alice@example.com",
		"müller@example.com",
		"\"user@name\"@example.com",
		"\"user name\"@example.com",
		"\"user\\ name\"@example.com",
		"alice@[192.0.2.1]",
		"alice@[IPv6:2001:db8::1]",
		"alice@localhost",
		"alice@example.123",
		"alice@example.com\n",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	v := emailvalidation.New()
	asciiFilter := emailvalidation.NewFilterValidation()
	unicodeFilter := emailvalidation.NewFilterUnicodeValidation()

	f.Fuzz(func(t *testing.T, input string) {
		aRes := v.Validate(input, asciiFilter)
		uRes := v.Validate(input, unicodeFilter)
		if aRes.IsValid() && !uRes.IsValid() {
			t.Fatalf("ASCII filter accepted %q but Unicode filter rejected it", input)
		}
		if (aRes.IsValid() || uRes.IsValid()) && strings.ContainsAny(input, "\r\n\x00") {
			t.Fatalf("filter accepted CR/LF/NUL in %q", input)
		}
		if (aRes.IsValid() || uRes.IsValid()) && len(input) > 254 {
			t.Fatalf("filter accepted input longer than 254 bytes (%d)", len(input))
		}
	})
}

type countingFakeResolver struct {
	inner emailvalidation.FakeDNSResolver
	calls int
	hosts map[string]struct{}
}

func (c *countingFakeResolver) LookupMX(ctx context.Context, host string) ([]emailvalidation.MXRecord, error) {
	c.calls++
	c.hosts[host] = struct{}{}
	return c.inner.LookupMX(ctx, host)
}

func (c *countingFakeResolver) LookupA(ctx context.Context, host string) ([]string, error) {
	c.calls++
	c.hosts[host] = struct{}{}
	return c.inner.LookupA(ctx, host)
}

func (c *countingFakeResolver) LookupAAAA(ctx context.Context, host string) ([]string, error) {
	c.calls++
	c.hosts[host] = struct{}{}
	return c.inner.LookupAAAA(ctx, host)
}

func FuzzDNSCheckValidation(f *testing.F) {
	seeds := []string{
		"",
		"alice@example.com",
		"alice@a.b.c.d.e.f.g.h.i.j.k.l.m.example.com",
		"alice@localhost",
		"alice@sub.TEST.",
		"alice@sub.invalid",
		"alice@müller.example.com",
		"alice@example.com\r\n",
		"alice@xn--invalid---.example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	base := emailvalidation.FakeDNSResolver{
		MX: map[string][]emailvalidation.MXRecord{
			"example.com": {{Host: "mail.example.com", Pref: 10}},
		},
	}

	f.Fuzz(func(t *testing.T, input string) {
		resolver := &countingFakeResolver{inner: base, hosts: make(map[string]struct{})}
		dns := emailvalidation.NewDNSCheckValidation(resolver, emailvalidation.WithParentDomainFallback(true))
		res := emailvalidation.New().ValidateContext(context.Background(), input, dns)
		if res.IsValid() != (res.Error() == nil) {
			t.Fatalf("inconsistent DNS result for %q", input)
		}
		if len(resolver.hosts) > emailvalidation.DefaultMaxDNSLookups {
			t.Fatalf("DNS checked %d distinct hosts for %q", len(resolver.hosts), input)
		}
		if resolver.calls > 3*emailvalidation.DefaultMaxDNSLookups {
			t.Fatalf("DNS made %d resolver calls for %q", resolver.calls, input)
		}
	})
}
