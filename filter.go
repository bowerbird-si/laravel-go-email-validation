package emailvalidation

import (
	"context"
	"net/netip"
	"strings"
	"unicode"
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
	if len(email) > maxEmailBytes {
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
	for local != "" {
		wordLength := 0
		if local[0] == '"' {
			wordLength = filterQuotedLength(local, allowUnicode)
		} else {
			for i, char := range local {
				if !validFilterAtomRune(char, allowUnicode) {
					break
				}
				wordLength = i + utf8.RuneLen(char)
			}
		}
		if wordLength == 0 {
			return false
		}
		if wordLength == len(local) {
			return true
		}
		if local[wordLength] != '.' {
			return false
		}
		local = local[wordLength+1:]
	}
	return false
}

func validFilterAtomRune(char rune, allowUnicode bool) bool {
	if char >= utf8.RuneSelf {
		return allowUnicode && (unicode.IsLetter(char) || unicode.IsNumber(char))
	}
	return asciiLetter(byte(char)) || asciiDigit(byte(char)) ||
		strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", char)
}

func filterQuotedLength(local string, allowUnicode bool) int {
	escaped := false
	for i, char := range local[1:] {
		switch {
		case escaped:
			if (char < 0x20 || char > 0x7e) && !(allowUnicode && (char == 'K' || char == 'ſ')) {
				return 0
			}
			escaped = false
		case char == '\\':
			escaped = true
		case char == '"':
			return i + 2
		case char >= utf8.RuneSelf && allowUnicode && (unicode.IsLetter(char) || unicode.IsNumber(char)):
		case char >= 0x21 && char <= 0x7e:
		default:
			return 0
		}
	}
	return 0
}

func validFilterDomain(domain string) bool {
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		literal := domain[1 : len(domain)-1]
		if len(literal) >= 5 && strings.EqualFold(literal[:5], "IPv6:") {
			return validFilterIPv6(literal[5:])
		}
		ip, err := netip.ParseAddr(literal)
		return err == nil && ip.Is4()
	}
	last := strings.LastIndexByte(domain, '.')
	if last < 0 || last+1 >= len(domain) || !asciiLetter(domain[last+1]) {
		return false
	}
	return asciiDNSLabels(domain)
}

func asciiDNSLabels(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > maxLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			b := label[i]
			if !asciiLetter(b) && !asciiDigit(b) && b != '-' {
				return false
			}
		}
	}
	return true
}

func validFilterIPv6(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is6() || ip.Zone() != "" {
		return false
	}
	if !strings.Contains(address, "::") {
		return true
	}
	groups := 0
	for part := range strings.SplitSeq(address, ":") {
		if part == "" {
			continue
		}
		if strings.ContainsRune(part, '.') {
			groups += 2
		} else {
			groups++
		}
	}
	return groups <= 6
}
