package emailvalidation

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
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
	Host string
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

// WithMaxDNSLookups limits the parent-domain walk to a positive number
// of candidate domains. For example, WithMaxDNSLookups(1) checks only the suffix.
func WithMaxDNSLookups(limit int) DNSOption {
	return func(config *dnsConfig) { config.maxLookups = limit }
}

// DNSCheckValidation checks whether a host or parent domain accepts mail.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation.
type DNSCheckValidation struct {
	resolver DNSResolver
	config   dnsConfig
}

type dnsConfig struct {
	maxLookups int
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

// Validate checks DNS records starting with the two-label suffix and walking
// toward the full host. Use an RFC strategy when address syntax also matters.
// PHP equivalent: Egulias\EmailValidator\Validation\DNSCheckValidation::isValid.
func (v *DNSCheckValidation) Validate(ctx context.Context, email string) Result {
	if v.resolver == nil || v.config.maxLookups <= 0 {
		return invalidConfig()
	}
	if len(email) > DefaultMaxInputBytes {
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	}

	host, reserved, valid := dnsHost(email)
	if reserved {
		return Result{err: invalidEmail(ReasonKindLocalOrReservedDomain, host, "")}
	}
	if !valid {
		return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}
	}

	labels := strings.Split(host, ".")
	var lookupFailure *InvalidEmail
	for count := 2; count <= len(labels) && count-1 <= v.config.maxLookups; count++ {
		result := v.checkHost(ctx, strings.Join(labels[len(labels)-count:], "."))
		if result.IsValid() || result.err.Reason.Kind == ReasonKindDomainAcceptsNoMail {
			return result
		}
		if result.err.Reason.Kind == ReasonKindUnableToGetDNSRecord {
			lookupFailure = result.err
		}
		if ctx.Err() != nil {
			return dnsFailure(ctx.Err())
		}
	}
	if lookupFailure != nil {
		return Result{err: lookupFailure}
	}
	return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}
}

func dnsHost(email string) (host string, reserved, valid bool) {
	host = email[strings.LastIndexByte(email, '@')+1:]
	if !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.Is(unicode.C, r)
	}) {
		return "", true, false
	}
	// UTS #46 folds these separators to dots. Doing it before the first
	// reserved-name check also handles IDNs with an alternate separator.
	host = dnsSeparators.Replace(host)
	host = strings.TrimRight(host, ".")
	if dnsReserved(host) {
		return strings.ToLower(host), true, false
	}
	ascii, err := lookupIDNA.ToASCII(host)
	if err != nil {
		return "", false, false
	}
	host = strings.TrimRight(strings.ToLower(ascii), ".")
	if dnsReserved(host) {
		return host, true, false
	}
	return host, false, len(host) <= maxDomainBytes && validDNSLabels(host)
}

var dnsSeparators = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

func dnsReserved(host string) bool {
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 {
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

func (v *DNSCheckValidation) checkHost(ctx context.Context, host string) Result {
	if err := ctx.Err(); err != nil {
		return dnsFailure(err)
	}
	mx, err := v.resolver.LookupMX(ctx, host)
	if err != nil || ctx.Err() != nil {
		return dnsFailure(contextError(ctx, err))
	}
	hasNull, hasMX := false, false
	for _, record := range mx {
		if record.Host == "" || record.Host == "." {
			hasNull = true
		} else {
			hasMX = true
		}
	}
	if hasNull {
		result := Result{err: invalidEmail(ReasonKindDomainAcceptsNoMail, "", "")}
		if !hasMX {
			result.addWarning(warningDefinitions[WarningNoDNSMXRecord])
		}
		return result
	}

	addresses, err := v.resolver.LookupA(ctx, host)
	if err != nil || ctx.Err() != nil {
		return dnsFailure(contextError(ctx, err))
	}
	if hasMX || len(addresses) != 0 {
		return Result{}
	}

	ipv6, err := v.resolver.LookupAAAA(ctx, host)
	if ctx.Err() != nil {
		return dnsFailure(ctx.Err())
	}
	if err == nil && len(ipv6) != 0 {
		return Result{}
	}
	return Result{err: invalidEmail(ReasonKindNoDNSRecord, "", "")}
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
	MX         map[string][]MXRecord
	A          map[string][]string
	AAAA       map[string][]string
	MXErrors   map[string]error
	AErrors    map[string]error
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
