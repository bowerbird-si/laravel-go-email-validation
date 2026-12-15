package emailvalidation

import (
	"regexp"
	"strings"
)

// As in Egulias\EmailValidator\Parser\DomainLiteral, a complete IPv4 literal
// can have leading zeros and an IPv6 literal can end with an IPv4 component.
var literalIPv4Suffix = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)

func (p *addressParser) parseDomainLiteral() *InvalidEmail {
	opening := p.current()
	after := opening.start + len(opening.value)
	if after >= len(p.input) || !strings.Contains(p.input[after:], "]") {
		return p.failure(ReasonKindExpectingDomainLiteralClose, "")
	}

	if p.next().kind == ':' || p.next().kind == TokenIPv6Tag && p.at(2).kind == TokenDoubleColon {
		p.warn(WarningIPV6ColonStart)
	}

	isIPv6 := false
	for p.position++; p.current().kind != ']'; p.position++ {
		switch p.current().kind {
		case TokenNUL:
			return p.failure(ReasonKindExpectingDTEXT, "")
		case '[':
			return invalidEmail(ReasonKindExpectingDTEXT, p.previous().value, "")
		case '\r':
			return invalidEmail(ReasonKindCRNoLF, p.previous().value, "")
		case '\n':
			p.warn(WarningObsoleteDTEXT)
		case TokenCRLF:
			if _, err := p.checkFold(); err != nil {
				return err
			}
			p.warn(WarningCFWSWithFWS)
		case ' ', '\t':
			p.warn(WarningCFWSWithFWS)
		case '\\':
			p.warn(WarningObsoleteDTEXT)
			return p.failure(ReasonKindUnusualElements, p.current().value)
		case TokenIPv6Tag:
			isIPv6 = true
		}
	}

	literal := p.input[opening.start+1 : p.current().start]
	p.checkLiteralAddress(literal, isIPv6)
	p.position++
	if p.current().kind != tokenEnd {
		return p.failure(ReasonKindExpectingATEXT, "Unexpected data after domain literal")
	}
	return nil
}

func (p *addressParser) checkLiteralAddress(literal string, isIPv6 bool) {
	ipv4 := literalIPv4Suffix.FindStringIndex(literal)
	if ipv4 != nil && ipv4[0] == 0 {
		p.warn(WarningAddressLiteral)
		return
	}
	if !isIPv6 {
		p.warn(WarningDomainLiteral)
		return
	}

	p.warn(WarningAddressLiteral)
	if ipv4 != nil {
		literal = literal[:ipv4[0]] + "0:0"
	}
	if p.previous().kind == ':' {
		p.warn(WarningIPV6ColonEnd)
	}

	body := literal[min(len(literal), len("IPv6:")):]
	groups := strings.Split(body, ":")
	for _, group := range groups {
		if len(group) > 4 || strings.ContainsFunc(group, func(r rune) bool {
			return !strings.ContainsRune("0123456789abcdefABCDEF", r)
		}) {
			p.warn(WarningIPV6BadChar)
			break
		}
	}

	first, last := strings.Index(body, "::"), strings.LastIndex(body, "::")
	maxGroups := 8
	switch {
	case first == -1:
		if len(groups) != maxGroups {
			p.warn(WarningIPV6GroupCount)
		}
	case first != last:
		p.warn(WarningIPV6DoubleColon)
	default:
		if first == 0 || first == len(body)-2 {
			maxGroups++
		}
		switch {
		case len(groups) > maxGroups:
			p.warn(WarningIPV6MaxGroups)
		case len(groups) == maxGroups:
			p.warn(WarningIPV6Deprecated)
		}
	}
}
