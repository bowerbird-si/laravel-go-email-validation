package emailvalidation

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// DefaultDNSTimeout is the default timeout per NetDNSResolver lookup.
const DefaultDNSTimeout = 5 * time.Second

// NetDNSResolver uses Go's DNS resolver. The zero value uses net.DefaultResolver
// with DefaultDNSTimeout. Applications can set their own resolver or timeout.
type NetDNSResolver struct {
	// Resolver performs DNS lookups. A nil Resolver uses net.DefaultResolver.
	Resolver *net.Resolver
	// Timeout caps each lookup. A non-positive value uses DefaultDNSTimeout.
	Timeout time.Duration
}

func (r NetDNSResolver) resolver() *net.Resolver {
	if r.Resolver != nil {
		return r.Resolver
	}
	return net.DefaultResolver
}

func (r NetDNSResolver) lookupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultDNSTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

// LookupMX queries for mail exchangers. An absent record is returned without an error.
func (r NetDNSResolver) LookupMX(ctx context.Context, host string) ([]MXRecord, error) {
	ctx, cancel := r.lookupContext(ctx)
	defer cancel()
	records, err := r.resolver().LookupMX(ctx, absoluteName(host))
	if err != nil {
		return nil, dnsRecordError(err)
	}
	mx := make([]MXRecord, 0, len(records))
	for _, record := range records {
		mx = append(mx, MXRecord{Host: record.Host, Pref: record.Pref})
	}
	return mx, nil
}

// LookupA queries for IPv4 addresses. An absent record is returned without an error.
func (r NetDNSResolver) LookupA(ctx context.Context, host string) ([]string, error) {
	return r.lookupIP(ctx, "ip4", host)
}

// LookupAAAA queries for IPv6 addresses. An absent record is returned without an error.
func (r NetDNSResolver) LookupAAAA(ctx context.Context, host string) ([]string, error) {
	return r.lookupIP(ctx, "ip6", host)
}

func (r NetDNSResolver) lookupIP(ctx context.Context, network, host string) ([]string, error) {
	ctx, cancel := r.lookupContext(ctx)
	defer cancel()
	addresses, err := r.resolver().LookupNetIP(ctx, network, absoluteName(host))
	if err != nil {
		return nil, dnsRecordError(err)
	}
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		result = append(result, address.String())
	}
	return result, nil
}

func absoluteName(host string) string { return strings.TrimRight(host, ".") + "." }

func dnsRecordError(err error) error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil
	}
	return err
}
