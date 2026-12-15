package emailvalidation

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDNSUpstreamAddresses(t *testing.T) {
	resolver := FakeDNSResolver{
		MX: map[string][]MXRecord{
			"example.org":              {{Host: "mx.example.org"}},
			"xn--andu-fqa.example.net": {{Host: "mx.example.net"}},
		},
	}
	strategy := NewDNSCheckValidation(resolver)
	for _, address := range []string{
		"Abc@example.org", "Abc@invalid.example.org", "ABC@example.org",
		"Abc.123@example.org", "user+mailbox/department=shipping@example.org",
		"!#$%&'*+-/=?^_`.{|}~@example.org",
		`"Abc@def"@example.org`, `"sample\ local"@example.org`, `"sample.\local"@example.org`,
		"info@ñandu.example.net", "ñandu@ñandu.example.net",
	} {
		if got := strategy.Validate(t.Context(), address); got.IsInvalid() {
			t.Errorf("DNS validation of %q: %v", address, got.Error())
		}
	}
}

func TestDNSRejectsHostsBeforeResolving(t *testing.T) {
	resolver := &recordingResolver{}
	strategy := NewDNSCheckValidation(resolver)
	for _, suffix := range ReservedDNSTopLevelNames {
		for _, address := range []string{suffix, "alias@sample." + strings.ToUpper(suffix) + ".."} {
			if err := strategy.Validate(t.Context(), address).Error(); err == nil || err.Reason.Kind != ReasonKindLocalOrReservedDomain {
				t.Errorf("reserved host %q = %v", address, err)
			}
		}
	}
	for _, address := range []string{
		"alias@", "alias@..", "alias@localhost", "alias@ sample.example.com",
		"alias@sample.example.com\x00", "alias@sample.example.com\r\n",
		"alias@sample.\u00adexample.com", "alias@sample。ＴＥＳＴ",
		"alias@sample.example.com\u00a0",
	} {
		if err := strategy.Validate(t.Context(), address).Error(); err == nil || err.Reason.Kind != ReasonKindLocalOrReservedDomain {
			t.Errorf("unsafe host %q = %v", address, err)
		}
	}
	for _, address := range []string{
		"alias@.example.com", "alias@bad..example.com", "alias@bad_.example.com",
		"alias@-bad.example.com", "alias@bad-.example.com", "alias@xn--a.example.com",
		"alias@" + strings.Repeat("a", 64) + ".example.com",
		"alias@" + strings.Repeat("ъ", 58) + ".example.com",
		"alias@" + strings.Repeat(strings.Repeat("a", 63)+".", 4) + "example.com",
	} {
		if err := strategy.Validate(t.Context(), address).Error(); err == nil || err.Reason.Kind != ReasonKindNoDNSRecord {
			t.Errorf("invalid IDNA host %q = %v", address, err)
		}
	}
	if len(resolver.hosts) != 0 {
		t.Errorf("unsafe inputs reached resolver: %q", resolver.hosts)
	}
}

func TestDNSParentWalkAndCap(t *testing.T) {
	address := "alias@x.y.z.example.com"
	for _, test := range []struct {
		limit int
		hosts []string
		valid bool
	}{
		{10, []string{"example.com", "z.example.com", "y.z.example.com"}, true},
		{2, []string{"example.com", "z.example.com"}, false},
		{1, []string{"example.com"}, false},
	} {
		resolver := &recordingResolver{FakeDNSResolver: FakeDNSResolver{A: map[string][]string{
			"y.z.example.com": {"192.0.2.1"},
		}}}
		validation := NewDNSCheckValidation(resolver, WithMaxDNSLookups(test.limit))
		if result := validation.Validate(t.Context(), address); result.IsValid() != test.valid || !slices.Equal(resolver.hosts, test.hosts) {
			t.Errorf("limit %d: result %v, hosts %q", test.limit, result.Error(), resolver.hosts)
		}
	}
	resolver := &recordingResolver{}
	if got := NewDNSCheckValidation(resolver).Validate(t.Context(), "alias@"+strings.Repeat("x.", 20)+"example.com"); got.IsValid() ||
		len(resolver.hosts) != DefaultMaxDNSLookups {
		t.Errorf("default cap: lookups %d, error %v", len(resolver.hosts), got.Error())
	}
}

func TestDNSRecords(t *testing.T) {
	const domain = "example.com"
	mx := map[string][]MXRecord{domain: {{Host: "mx.example.com", Pref: 10}}}
	a := map[string][]string{domain: {"192.0.2.1"}}
	aaaa := map[string][]string{domain: {"2001:db8::1"}}
	backendFailure := errors.New("private resolver failure")
	lookupErrors := map[string]error{domain: backendFailure}
	tests := []struct {
		name      string
		resolver  FakeDNSResolver
		reason    ReasonKind
		mxWarning bool
	}{
		{name: "MX", resolver: FakeDNSResolver{MX: mx}},
		{name: "A", resolver: FakeDNSResolver{A: a}},
		{name: "AAAA", resolver: FakeDNSResolver{AAAA: aaaa}},
		{name: "no records", reason: ReasonKindNoDNSRecord},
		{name: "AAAA failure ignored", resolver: FakeDNSResolver{AAAAErrors: lookupErrors}, reason: ReasonKindNoDNSRecord},
		{name: "A with AAAA failure", resolver: FakeDNSResolver{A: a, AAAAErrors: lookupErrors}},
		{name: "MX failure", resolver: FakeDNSResolver{MXErrors: lookupErrors, A: a}, reason: ReasonKindUnableToGetDNSRecord},
		{name: "A failure", resolver: FakeDNSResolver{AErrors: lookupErrors, MX: mx}, reason: ReasonKindUnableToGetDNSRecord},
		{
			name:     "null MX with A and AAAA",
			resolver: FakeDNSResolver{MX: map[string][]MXRecord{domain: {{Host: "."}}}, A: a, AAAA: aaaa},
			reason:   ReasonKindDomainAcceptsNoMail, mxWarning: true,
		},
		{
			name:     "empty MX with A and AAAA",
			resolver: FakeDNSResolver{MX: map[string][]MXRecord{domain: {{}}}, A: a, AAAA: aaaa},
			reason:   ReasonKindDomainAcceptsNoMail, mxWarning: true,
		},
		{
			name:     "mixed MX and null MX",
			resolver: FakeDNSResolver{MX: map[string][]MXRecord{domain: {{Host: "mx.example.com"}, {Host: "."}}}, A: a},
			reason:   ReasonKindDomainAcceptsNoMail,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := NewDNSCheckValidation(test.resolver).Validate(t.Context(), "alias@INVALID.EXAMPLE.COM.")
			if test.reason == "" {
				if result.IsInvalid() {
					t.Fatalf("unexpected failure: %v", result.Error())
				}
			} else if err := result.Error(); err == nil || err.Reason.Kind != test.reason {
				t.Fatalf("DNS error = %v, want %s", err, test.reason)
			}
			if result.HasWarning(WarningNoDNSMXRecord) != test.mxWarning {
				t.Errorf("DNS warnings = %v", result.Warnings())
			}
			if test.reason == ReasonKindUnableToGetDNSRecord {
				err := result.Error()
				if !errors.Is(err, ErrDNSLookupFailed) || strings.Contains(err.Error(), backendFailure.Error()) {
					t.Errorf("DNS error cause or redaction: %v", err)
				}
			}
		})
	}
}

func TestDNSContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resolver := &recordingResolver{}
	result := NewDNSCheckValidation(resolver).Validate(ctx, "alias@invalid.example.com")
	if err := result.Error(); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrDNSLookupFailed) ||
		len(resolver.hosts) != 0 {
		t.Fatalf("pre-cancelled DNS: %v, requests %q", err, resolver.hosts)
	}
	ctx, cancel = context.WithCancel(t.Context())
	resolver.cancel = cancel
	result = NewDNSCheckValidation(resolver).Validate(ctx, "alias@invalid.example.com")
	if err := result.Error(); !errors.Is(err, context.Canceled) || len(resolver.hosts) != 1 {
		t.Fatalf("in-flight cancellation: %v, requests %q", err, resolver.hosts)
	}
}

func TestNetResolverClassifiesDNSErrorsAndAppliesTimeout(t *testing.T) {
	absent := &net.DNSError{IsNotFound: true}
	unavailable := &net.DNSError{IsTemporary: true}
	if dnsRecordError(absent) != nil || dnsRecordError(unavailable) != unavailable {
		t.Fatal("only absent DNS records should suppress the error")
	}
	ctx, cancel := (NetDNSResolver{}).lookupContext(t.Context())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > DefaultDNSTimeout {
		t.Fatalf("default DNS deadline = %v, exists %t", deadline, ok)
	}
	if got := absoluteName("example.com"); got != "example.com." {
		t.Errorf("absoluteName = %q", got)
	}
}

type recordingResolver struct {
	FakeDNSResolver
	hosts  []string
	cancel context.CancelFunc
}

func (r *recordingResolver) LookupMX(ctx context.Context, host string) ([]MXRecord, error) {
	r.hosts = append(r.hosts, host)
	if r.cancel != nil {
		r.cancel()
	}
	return r.FakeDNSResolver.LookupMX(ctx, host)
}
