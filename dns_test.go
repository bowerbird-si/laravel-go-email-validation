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
		"Abc@example.org", "ABC@example.org",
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
		"alias@aא.example.com", "alias@אa.example.com", "alias@.example.com",
		"alias@" + strings.Repeat("ü", 129) + ".example.com", "alias@bad..example.com", "alias@bad_.example.com",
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
		{10, []string{"x.y.z.example.com", "y.z.example.com"}, true},
		{2, []string{"x.y.z.example.com", "y.z.example.com"}, true},
		{1, []string{"x.y.z.example.com"}, false},
	} {
		resolver := &recordingResolver{FakeDNSResolver: FakeDNSResolver{A: map[string][]string{
			"y.z.example.com": {"192.0.2.1"},
		}}}
		validation := NewDNSCheckValidation(resolver, WithParentDomainFallback(true), WithMaxDNSLookups(test.limit))
		if result := validation.Validate(t.Context(), address); result.IsValid() != test.valid || !slices.Equal(resolver.hosts, test.hosts) {
			t.Errorf("limit %d: result %v, hosts %q", test.limit, result.Error(), resolver.hosts)
		}
	}
	resolver := &recordingResolver{}
	if got := NewDNSCheckValidation(resolver, WithParentDomainFallback(true)).Validate(t.Context(), "alias@"+strings.Repeat("x.", 20)+"example.com"); got.IsValid() ||
		len(resolver.hosts) != DefaultMaxDNSLookups {
		t.Errorf("default cap: lookups %d, error %v", len(resolver.hosts), got.Error())
	}
}

func TestDNSExactHostAndParentFallback(t *testing.T) {
	const child = "child.example.com"
	const parent = "example.com"
	for _, tc := range []struct {
		name     string
		resolver FakeDNSResolver
		reason   ReasonKind
	}{
		{
			name: "child Null MX",
			resolver: FakeDNSResolver{
				MX: map[string][]MXRecord{child: {{Host: "."}}, parent: {{Host: "mx.example.com"}}},
				A:  map[string][]string{parent: {"192.0.2.1"}},
			},
			reason: ReasonKindDomainAcceptsNoMail,
		},
		{
			name: "child SERVFAIL",
			resolver: FakeDNSResolver{
				MXErrors: map[string]error{child: errors.New("SERVFAIL")},
				MX:       map[string][]MXRecord{parent: {{Host: "mx.example.com"}}},
				A:        map[string][]string{parent: {"192.0.2.1"}},
			},
			reason: ReasonKindUnableToGetDNSRecord,
		},
		{
			name: "child MX with parent Null MX",
			resolver: FakeDNSResolver{MX: map[string][]MXRecord{
				child: {{Host: "mx.example.com"}}, parent: {{Host: "."}},
			}},
		},
		{
			name:     "child NODATA",
			resolver: FakeDNSResolver{MX: map[string][]MXRecord{parent: {{Host: "mx.example.com"}}}},
			reason:   ReasonKindNoDNSRecord,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, fallback := range []bool{false, true} {
				resolver := &recordingResolver{FakeDNSResolver: tc.resolver}
				dns := NewDNSCheckValidation(resolver)
				if fallback {
					dns = NewDNSCheckValidation(resolver, WithParentDomainFallback(true))
				}
				want, hosts := tc.reason, []string{child}
				if fallback && want == ReasonKindNoDNSRecord {
					want, hosts = "", append(hosts, parent)
				}
				result := dns.Validate(t.Context(), "alias@"+child)
				var got ReasonKind
				if err := result.Error(); err != nil {
					got = err.Reason.Kind
				}
				if got != want || !slices.Equal(resolver.hosts, hosts) {
					t.Errorf("fallback=%t: got reason %q and hosts %q, want %q and %q",
						fallback, got, resolver.hosts, want, hosts)
				}
			}
		})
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
		{name: "AAAA-only failure", resolver: FakeDNSResolver{AAAAErrors: lookupErrors}, reason: ReasonKindUnableToGetDNSRecord},
		{name: "MX with AAAA failure", resolver: FakeDNSResolver{MX: mx, AAAAErrors: lookupErrors}},
		{name: "malformed MX", resolver: FakeDNSResolver{MX: map[string][]MXRecord{domain: {{Host: "bad host"}}}}, reason: ReasonKindNoDNSRecord},
		{name: "malformed A", resolver: FakeDNSResolver{A: map[string][]string{domain: {"", "not-an-ip", "::1"}}}, reason: ReasonKindNoDNSRecord},
		{name: "malformed AAAA", resolver: FakeDNSResolver{AAAA: map[string][]string{domain: {"", "192.0.2.1", "fe80::1%eth0"}}}, reason: ReasonKindNoDNSRecord},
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
			result := NewDNSCheckValidation(test.resolver).Validate(t.Context(), "alias@EXAMPLE.COM.")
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
	hosts    []string
	allCalls []string
	cancel   context.CancelFunc
}

func (r *recordingResolver) LookupMX(ctx context.Context, host string) ([]MXRecord, error) {
	r.hosts = append(r.hosts, host)
	r.allCalls = append(r.allCalls, "MX:"+host)
	if r.cancel != nil {
		r.cancel()
	}
	return r.FakeDNSResolver.LookupMX(ctx, host)
}

func (r *recordingResolver) LookupA(ctx context.Context, host string) ([]string, error) {
	r.allCalls = append(r.allCalls, "A:"+host)
	return r.FakeDNSResolver.LookupA(ctx, host)
}

func (r *recordingResolver) LookupAAAA(ctx context.Context, host string) ([]string, error) {
	r.allCalls = append(r.allCalls, "AAAA:"+host)
	return r.FakeDNSResolver.LookupAAAA(ctx, host)
}

func TestDNSRejectsDoubleTrailingDotAndUnusableMXRRset(t *testing.T) {
	v := New()

	// Multiple trailing dots on an MX target must not be accepted as a valid hostname.
	doubleDot := FakeDNSResolver{
		MX: map[string][]MXRecord{
			"example.com": {{Host: "mail.example.com..", Pref: 10}},
		},
	}
	if res := v.Validate("alice@example.com", NewDNSCheckValidation(doubleDot)); res.IsValid() || res.Error().Reason.Kind != ReasonKindNoDNSRecord {
		t.Fatalf("double-dot MX target: valid=%v err=%v", res.IsValid(), res.Error())
	}

	// Single trailing DNS root dot remains valid.
	singleDot := FakeDNSResolver{
		MX: map[string][]MXRecord{
			"example.com": {{Host: "mail.example.com.", Pref: 10}},
		},
	}
	if res := v.Validate("alice@example.com", NewDNSCheckValidation(singleDot)); res.IsInvalid() {
		t.Fatalf("single-dot MX target failed: %v", res.Error())
	}

	// RFC 5321 §5.1: an MX RRset with only malformed exchangers must fail terminally,
	// without falling back to A/AAAA on the same host or MX on a parent domain.
	unusableMX := FakeDNSResolver{
		MX: map[string][]MXRecord{
			"child.example.com": {{Host: "bad host", Pref: 10}},
			"example.com":       {{Host: "mail.example.com", Pref: 10}},
		},
		A: map[string][]string{
			"child.example.com": {"192.0.2.1"},
		},
		AAAA: map[string][]string{
			"child.example.com": {"2001:db8::1"},
		},
	}
	for _, fallback := range []bool{false, true} {
		strategy := NewDNSCheckValidation(unusableMX, WithParentDomainFallback(fallback))
		res := v.Validate("alice@child.example.com", strategy)
		if res.IsValid() || res.Error().Reason.Kind != ReasonKindNoDNSRecord {
			t.Fatalf("unusable MX RRset (fallback=%t): valid=%v err=%v",
				fallback, res.IsValid(), res.Error())
		}
	}
}

func TestDNSReservedHomeArpaBareInputsAndIPSuffixes(t *testing.T) {
	// RFC 8375 home.arpa and subdomains are reserved and make zero resolver calls.
	rec := &recordingResolver{
		FakeDNSResolver: FakeDNSResolver{
			A: map[string][]string{
				"home.arpa":      {"192.0.2.1"},
				"mail.home.arpa": {"192.0.2.1"},
				"example.com":    {"192.0.2.1"},
			},
		},
	}
	strategy := NewDNSCheckValidation(rec)
	for _, addr := range []string{"user@home.arpa", "user@mail.home.arpa", "user@MAIL.HOME.ARPA."} {
		res := strategy.Validate(t.Context(), addr)
		if res.IsValid() || res.Error().Reason.Kind != ReasonKindLocalOrReservedDomain {
			t.Fatalf("home.arpa %q: valid=%v err=%v", addr, res.IsValid(), res.Error())
		}
	}
	// Bare inputs without '@' (or empty local part) are rejected before any resolver call.
	for _, addr := range []string{"example.com", "mail.example.com", "@example.com"} {
		res := strategy.Validate(t.Context(), addr)
		if res.IsValid() || res.Error().Reason.Kind != ReasonKindNoLocalPart {
			t.Fatalf("bare/missing-local input %q: valid=%v err=%v", addr, res.IsValid(), res.Error())
		}
	}
	if len(rec.allCalls) != 0 {
		t.Fatalf("expected zero DNS lookups for reserved/bare inputs, got %v", rec.allCalls)
	}

	// IP-shaped suffixes under WithParentDomainFallback(true) must stop the walk
	// without querying the IP literal or any shorter numeric suffix (e.g. 0.2.1, 2.1).
	ipRec := &recordingResolver{
		FakeDNSResolver: FakeDNSResolver{
			A: map[string][]string{
				"192.0.2.1": {"192.0.2.1"},
				"0.2.1":     {"192.0.2.1"},
				"2.1":       {"192.0.2.1"},
			},
		},
	}
	fallback := NewDNSCheckValidation(ipRec, WithParentDomainFallback(true))
	res := fallback.Validate(t.Context(), "user@sub.192.0.2.1")
	if res.IsValid() {
		t.Fatalf("expected user@sub.192.0.2.1 to be invalid, got valid")
	}
	for _, call := range ipRec.allCalls {
		if !strings.HasSuffix(call, ":sub.192.0.2.1") {
			t.Fatalf("parent-domain fallback queried IP-shaped suffix %q: %v", call, ipRec.allCalls)
		}
	}
	// Exact IPv4 host must make zero lookups in both default and parent-fallback modes.
	for _, withFallback := range []bool{false, true} {
		ipRec.hosts = nil
		ipRec.allCalls = nil
		strategy := NewDNSCheckValidation(ipRec, WithParentDomainFallback(withFallback))
		if res := strategy.Validate(t.Context(), "user@192.0.2.1"); res.IsValid() {
			t.Fatalf("expected user@192.0.2.1 to be invalid (fallback=%t)", withFallback)
		}
		if len(ipRec.allCalls) != 0 {
			t.Fatalf("expected zero DNS lookups for user@192.0.2.1 (fallback=%t), got %v", withFallback, ipRec.allCalls)
		}
	}
}
