package emailvalidation

import (
	"strings"

	"golang.org/x/net/idna"
)

var lookupIDNA = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(false))

func (p *addressParser) parseDomain() *InvalidEmail {
	if p.current().kind == tokenEnd {
		return p.failure(ReasonKindNoDomainPart, "")
	}
	p.position++
	start := p.current().start
	switch p.current().kind {
	case tokenEnd:
		return p.failure(ReasonKindNoDomainPart, "")
	case ' ':
		if p.next().kind != tokenGeneric {
			return p.failure(ReasonKindNoDomainPart, "")
		}
	case '.':
		return p.failure(ReasonKindDotAtStart, "")
	case '-':
		return p.failure(ReasonKindDomainHyphened, "After AT")
	case '@':
		return p.failure(ReasonKindConsecutiveAt, "")
	case '(':
		p.warn(WarningDeprecatedComment)
	}

	var label strings.Builder
	hasTLD := false
	for p.current().kind != tokenEnd {
		var err *InvalidEmail
		switch p.current().kind {
		case '(':
			err = p.parseComment(true)
			if err != nil {
				return err
			}
			label.WriteString(p.current().value)
		case ')':
			return p.failure(ReasonKindUnOpenedComment, "")
		case '[':
			err = p.parseDomainLiteral()
			if !hasTLD {
				p.warn(WarningTLD)
			}
			if err != nil {
				return err
			}
			return p.saveDomain(start)
		case '.':
			if p.next().kind == '.' {
				return p.failure(ReasonKindConsecutiveDot, "")
			}
			if err := p.checkLabel(label.String()); err != nil {
				return err
			}
			label.Reset()
			label.WriteString(p.current().value)
			hasTLD = hasTLD || p.next().kind == tokenGeneric
		case '-':
			if p.next().kind == '.' {
				return p.failure(ReasonKindDomainHyphened, "Hypen found near DOT")
			}
			label.WriteString(p.current().value)
		default:
			if err := p.checkDomainToken(); err != nil {
				return err
			}
			label.WriteString(p.current().value)
		}
		p.position++
	}

	if err := p.checkLabel(label.String()); err != nil {
		return err
	}
	if !hasTLD {
		p.warn(WarningTLD)
	}
	switch p.previous().kind {
	case '.':
		return p.failure(ReasonKindDotAtEnd, "")
	case '-':
		return invalidEmail(ReasonKindDomainHyphened, "-", "Hypen found at the end of the domain")
	}
	return p.saveDomain(start)
}

func (p *addressParser) checkDomainToken() *InvalidEmail {
	kind := p.current().kind
	switch kind {
	case '/', '\\':
		return p.failure(ReasonKindCharNotAllowed, "")
	case TokenIPv6Tag:
		if !p.messageID {
			break
		}
		fallthrough
	case tokenGeneric:
		return nil
	case TokenNUL, '[':
		break
	default:
		if err := p.parseFWS(); err != nil {
			return err
		}
		if p.messageID && validIDRightToken(kind) {
			return nil
		}
	}
	return p.failure(ReasonKindExpectingATEXT, "Invalid token in domain: "+p.current().value)
}

func (p *addressParser) checkLabel(label string) *InvalidEmail {
	if containsNonASCII(label) {
		// ToASCII still returns the encoded form for many invalid labels.
		// RFC syntax and DNS lookup deliberately apply different IDNA rules.
		label, _ = lookupIDNA.ToASCII(label)
		// UTS #46 can map Unicode separators to dots.
		for part := range strings.SplitSeq(label, ".") {
			if len(part) > maxLabelBytes {
				return p.failure(ReasonKindLabelTooLong, "")
			}
		}
	} else if len(label) > maxLabelBytes {
		return p.failure(ReasonKindLabelTooLong, "")
	}
	if strings.HasPrefix(strings.ToLower(label), "xn--") {
		if _, err := lookupIDNA.ToASCII(label); err != nil {
			return p.failure(ReasonKindExpectingATEXT, "Invalid IDNA label")
		}
	}
	return nil
}

func (p *addressParser) saveDomain(start int) *InvalidEmail {
	p.result.domain = p.input[start:]
	if len(p.result.domain) > maxDomainBytes {
		return p.failure(ReasonKindDomainTooLong, "")
	}
	if containsNonASCII(p.result.domain) {
		ascii, err := lookupIDNA.ToASCII(p.result.domain)
		if err == nil && len(ascii) > maxDomainBytes {
			return p.failure(ReasonKindDomainTooLong, "")
		}
	}
	return nil
}

func containsNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}
