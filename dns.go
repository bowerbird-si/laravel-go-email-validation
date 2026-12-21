package emailvalidation

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// DefaultMaxDNSLookups bounds the number of candidate domains checked per address.
const DefaultMaxDNSLookups = 10

// ReservedDNSTopLevelNames lists the DNS suffixes excluded by default. Editing
// this copy of the list does not change validation behavior.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation::RESERVED_DNS_TOP_LEVEL_NAMES.
var ReservedDNSTopLevelNames = reservedDNSTopLevelNames

var reservedDNSTopLevelNames = [...]string{
	"test", "example", "invalid", "localhost", "local", "intranet",
	"internal", "private", "corp", "home", "lan",
}

// MXRecord identifies the mail exchanger and preference for a host.
type MXRecord struct {
	// Host is the mail exchanger's DNS name. An empty name or "." represents Null MX.
	Host string
	// Pref is the MX preference from the record. Lower values take priority in SMTP.
	Pref uint16
}

// DNSResolver supplies DNS records for a host. Empty records with a nil error
// indicate that no records of that type exist.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSGetRecordWrapper.
type DNSResolver interface {
	// LookupMX returns the host's mail exchangers.
	LookupMX(ctx context.Context, host string) ([]MXRecord, error)
	// LookupA returns the host's IPv4 addresses.
	LookupA(ctx context.Context, host string) ([]string, error)
	// LookupAAAA returns the host's IPv6 addresses.
	LookupAAAA(ctx context.Context, host string) ([]string, error)
}

// DNSOption configures DNSCheckValidation.
type DNSOption func(*dnsConfig)

// WithMaxDNSLookups limits the walk to a positive number of candidate
// domains. For example, WithMaxDNSLookups(1) checks only the exact host.
func WithMaxDNSLookups(limit int) DNSOption {
	return func(config *dnsConfig) { config.maxLookups = limit }
}

// WithParentDomainFallback allows a walk from the exact host to its
// two-label suffix when the preceding candidate has no usable DNS records.
// For example, WithParentDomainFallback(true) can check example.com after
// an empty result for sub.example.com.
func WithParentDomainFallback(enabled bool) DNSOption {
	return func(config *dnsConfig) { config.parentFallback = enabled }
}

// DNSCheckValidation checks whether the exact host accepts mail by default.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation.
type DNSCheckValidation struct {
	resolver DNSResolver
	config   dnsConfig
}

type dnsConfig struct {
	maxLookups     int
	parentFallback bool
}

// NewDNSCheckValidation constructs a strategy. A nil resolver uses NetDNSResolver.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation::__construct.
func NewDNSCheckValidation(resolver DNSResolver, opts ...DNSOption) *DNSCheckValidation {
	if resolver == nil {
		resolver = NetDNSResolver{}
	}
	config := dnsConfig{maxLookups: DefaultMaxDNSLookups}
	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}
	return &DNSCheckValidation{resolver: resolver, config: config}
}

// Validate checks DNS records for the exact host first. An optional parent
// walk stops on usable records, Null MX, or lookup failure. Use an RFC
// strategy when address syntax also matters.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation::isValid.
func (v *DNSCheckValidation) Validate(ctx context.Context, email string) Result {
	if v.resolver == nil || v.config.maxLookups <= 0 {
		return invalidConfig()
	}
	if len(email) > DefaultMaxInputBytes {
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	}

	host, kind := dnsHost(email)
	if kind != "" {
		if kind == ReasonKindLocalOrReservedDomain {
			return Result{err: invalidEmail(kind, host, "")}
		}
		return Result{err: invalidEmail(kind, "", "")}
	}

	if _, err := netip.ParseAddr(host); err == nil {
		return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}
	}

	candidates := 1
	if v.config.parentFallback {
		candidates = min(strings.Count(host, "."), v.config.maxLookups)
	}
	result := Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}
	for range candidates {
		if _, err := netip.ParseAddr(host); err == nil {
			return result
		}
		var terminal bool
		result, terminal = v.checkHost(ctx, host)
		if result.IsValid() || terminal || result.err.Reason.Kind != ReasonKindNoDNSRecord {
			return result
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return result
}

var dnsIDNA = idna.New(
	idna.MapForLookup(), idna.StrictDomainName(true), idna.ValidateLabels(true),
	idna.VerifyDNSLength(true), idna.BidiRule(),
)

func dnsHost(email string) (host string, errKind ReasonKind) {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		bare := strings.TrimRight(domainSeparators.Replace(email), ".")
		if !utf8.ValidString(bare) || strings.ContainsFunc(bare, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.Is(unicode.C, r)
		}) {
			return "", ReasonKindLocalOrReservedDomain
		}
		if dnsReserved(bare) {
			return strings.ToLower(bare), ReasonKindLocalOrReservedDomain
		}
		return "", ReasonKindNoLocalPart
	}
	if at == 0 {
		return "", ReasonKindNoLocalPart
	}
	host = email[at+1:]
	if !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.Is(unicode.C, r)
	}) {
		return "", ReasonKindLocalOrReservedDomain
	}
	// UTS #46 folds these separators to dots. Doing it before the first
	// reserved-name check also handles IDNs with an alternate separator.
	host = domainSeparators.Replace(host)
	host = strings.TrimRight(host, ".")
	if dnsReserved(host) {
		return strings.ToLower(host), ReasonKindLocalOrReservedDomain
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > maxRawIDNALabelBytes {
			return "", ReasonKindNoDNSRecord
		}
	}
	ascii, err := dnsIDNA.ToASCII(host)
	if err != nil {
		return "", ReasonKindNoDNSRecord
	}
	host = strings.TrimRight(strings.ToLower(ascii), ".")
	if dnsReserved(host) {
		return host, ReasonKindLocalOrReservedDomain
	}
	if len(host) > maxDomainBytes || !validDNSLabels(host) {
		return "", ReasonKindNoDNSRecord
	}
	return host, ""
}

func dnsReserved(host string) bool {
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 {
		return true
	}
	if strings.EqualFold(host, "home.arpa") ||
		(len(host) > len(".home.arpa") && strings.EqualFold(host[len(host)-len(".home.arpa"):], ".home.arpa")) {
		return true
	}
	for _, suffix := range reservedDNSTopLevelNames {
		if strings.EqualFold(host[dot+1:], suffix) {
			return true
		}
	}
	return false
}

func validDNSLabels(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > maxLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if char := label[i]; char != '-' && !asciiLetter(char) && !asciiDigit(char) {
				return false
			}
		}
	}
	return true
}

func (v *DNSCheckValidation) checkHost(ctx context.Context, host string) (Result, bool) {
	if err := ctx.Err(); err != nil {
		return dnsFailure(err), true
	}
	mx, err := v.resolver.LookupMX(ctx, host)
	if err != nil || ctx.Err() != nil {
		return dnsFailure(contextError(ctx, err)), true
	}
	hasNull, hasMX := false, false
	for _, record := range mx {
		if record.Host == "" || record.Host == "." {
			hasNull = true
		} else if target := strings.TrimSuffix(record.Host, "."); len(target) > 0 && len(target) <= maxDomainBytes && validDNSLabels(target) {
			hasMX = true
		}
	}
	if hasNull {
		result := Result{err: invalidEmail(ReasonKindDomainAcceptsNoMail, "", "")}
		if !hasMX {
			result.addWarning(warningDefinitions[WarningNoDNSMXRecord])
		}
		return result, true
	}
	if len(mx) > 0 && !hasMX {
		// RFC 5321 §5.1: an authoritative MX RRset containing only unusable
		// exchangers must not fall back to A/AAAA or parent domains.
		return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}, true
	}

	addresses, err := v.resolver.LookupA(ctx, host)
	if err != nil || ctx.Err() != nil {
		return dnsFailure(contextError(ctx, err)), true
	}
	if hasMX || hasDNSAddress(addresses, netip.Addr.Is4) {
		return Result{}, true
	}

	ipv6, err := v.resolver.LookupAAAA(ctx, host)
	if err != nil || ctx.Err() != nil {
		return dnsFailure(contextError(ctx, err)), true
	}
	if hasDNSAddress(ipv6, netip.Addr.Is6) {
		return Result{}, true
	}
	return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}, false
}

func hasDNSAddress(records []string, matchesFamily func(netip.Addr) bool) bool {
	for _, record := range records {
		addr, err := netip.ParseAddr(record)
		if err == nil && addr.Zone() == "" && matchesFamily(addr) {
			return true
		}
	}
	return false
}

func contextError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func dnsFailure(cause error) Result {
	err := invalidEmail(ReasonKindUnableToGetDNSRecord, "", "")
	switch {
	case errors.Is(cause, context.Canceled):
		err.cause = errors.Join(ErrDNSLookupFailed, context.Canceled)
	case errors.Is(cause, context.DeadlineExceeded):
		err.cause = errors.Join(ErrDNSLookupFailed, context.DeadlineExceeded)
	}
	return Result{err: err}
}

// FakeDNSResolver returns fixture data without network access. Initialize its
// maps before using it concurrently and treat the maps as read-only afterward.
type FakeDNSResolver struct {
	// MX maps hostnames to mail exchanger records.
	MX map[string][]MXRecord
	// A maps hostnames to IPv4 address records.
	A map[string][]string
	// AAAA maps hostnames to IPv6 address records.
	AAAA map[string][]string
	// MXErrors maps hostnames to simulated MX lookup errors.
	MXErrors map[string]error
	// AErrors maps hostnames to simulated A lookup errors.
	AErrors map[string]error
	// AAAAErrors maps hostnames to simulated AAAA lookup errors.
	AAAAErrors map[string]error
}

// LookupMX returns a copy of the fake MX records or the configured error.
func (r FakeDNSResolver) LookupMX(ctx context.Context, host string) ([]MXRecord, error) {
	return fakeLookup(ctx, host, r.MX, r.MXErrors)
}

// LookupA returns a copy of the fake A records or the configured error.
func (r FakeDNSResolver) LookupA(ctx context.Context, host string) ([]string, error) {
	return fakeLookup(ctx, host, r.A, r.AErrors)
}

// LookupAAAA returns a copy of the fake AAAA records or the configured error.
func (r FakeDNSResolver) LookupAAAA(ctx context.Context, host string) ([]string, error) {
	return fakeLookup(ctx, host, r.AAAA, r.AAAAErrors)
}

func fakeLookup[T any](ctx context.Context, host string, records map[string][]T, lookupErrors map[string]error) ([]T, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := lookupErrors[host]; err != nil {
		return nil, err
	}
	return append([]T(nil), records[host]...), nil
}
