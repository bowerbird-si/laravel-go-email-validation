package emailvalidation

import (
	"context"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const maxFilterLocalLength = 64

// FilterValidation applies the syntax used by PHP's FILTER_VALIDATE_EMAIL.
type FilterValidation struct{}

// NewFilterValidation constructs the ASCII filter strategy.
// PHP equivalent: filter_var with FILTER_VALIDATE_EMAIL.
func NewFilterValidation() *FilterValidation { return &FilterValidation{} }

// Validate checks the byte lengths, local part, and ASCII hostname or IP literal.
func (*FilterValidation) Validate(_ context.Context, email string) Result {
	return filterEmail(email, false)
}

// FilterUnicodeValidation applies FILTER_VALIDATE_EMAIL with FILTER_FLAG_EMAIL_UNICODE.
type FilterUnicodeValidation struct{}

// NewFilterUnicodeValidation constructs the filter strategy that allows Unicode local parts.
// PHP equivalent: filter_var with FILTER_VALIDATE_EMAIL and FILTER_FLAG_EMAIL_UNICODE.
func NewFilterUnicodeValidation() *FilterUnicodeValidation { return &FilterUnicodeValidation{} }

// Validate checks an email with an optional UTF-8 local part and an ASCII domain.
func (*FilterUnicodeValidation) Validate(_ context.Context, email string) Result {
	return filterEmail(email, true)
}

func filterEmail(email string, allowUnicode bool) Result {
	if len(email) > 320 {
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return Result{err: invalidEmail(ReasonKindNoLocalPart, "", "")}
	}
	local, domain := email[:at], email[at+1:]
	localLength := len(local)
	if allowUnicode {
		localLength = utf8.RuneCountInString(local)
	}
	if localLength > maxFilterLocalLength || !validFilterLocal(local, allowUnicode) {
		return Result{err: invalidEmail(ReasonKindExpectingATEXT, "", "Invalid filter local part")}
	}
	if domain == "" {
		return Result{err: invalidEmail(ReasonKindNoDomainPart, "", "")}
	}
	if len(domain) > maxDomainBytes {
		return Result{err: invalidEmail(ReasonKindDomainTooLong, "", "")}
	}
	if !validFilterDomain(domain) {
		return Result{err: invalidEmail(ReasonKindExpectingATEXT, "", "Invalid filter domain")}
	}
	return Result{local: local, domain: domain}
}

func validFilterLocal(local string, allowUnicode bool) bool {
	if !utf8.ValidString(local) {
		return false
	}
	if local[0] == '"' {
		return validFilterQuoted(local, allowUnicode)
	}
	prev := '.'
	for _, char := range local {
		switch {
		case char == '.' && prev != '.':
		case char >= utf8.RuneSelf && allowUnicode:
		case char < utf8.RuneSelf && (asciiLetter(byte(char)) || asciiDigit(byte(char)) ||
			strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", char)):
		default:
			return false
		}
		prev = char
	}
	return prev != '.'
}

func validFilterQuoted(local string, allowUnicode bool) bool {
	if len(local) < 2 || local[len(local)-1] != '"' {
		return false
	}
	escaped := false
	for _, char := range local[1 : len(local)-1] {
		switch {
		case escaped:
			if char < 0x20 || char > 0x7e {
				return false
			}
			escaped = false
		case char == '\\':
			escaped = true
		case char >= utf8.RuneSelf && allowUnicode:
		case char >= 0x21 && char <= 0x7e && char != '"':
		default:
			return false
		}
	}
	return !escaped
}

func validFilterDomain(domain string) bool {
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		literal := domain[1 : len(domain)-1]
		if len(literal) >= 5 && strings.EqualFold(literal[:5], "IPv6:") {
			ip, err := netip.ParseAddr(literal[5:])
			return err == nil && ip.Is6() && ip.Zone() == ""
		}
		ip, err := netip.ParseAddr(literal)
		return err == nil && ip.Is4()
	}
	last := strings.LastIndexByte(domain, '.')
	return last >= 0 && last+1 < len(domain) && asciiLetter(domain[last+1]) && validDNSLabels(domain)
}
