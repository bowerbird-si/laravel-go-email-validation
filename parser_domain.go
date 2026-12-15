package emailvalidation

import (
	"strings"

	"golang.org/x/net/idna"
)

var lookupIDNA = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(false))

// Bound the raw label before IDNA can invoke the Punycode encoder.
const maxRawIDNALabelBytes = 256

var domainSeparators = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")

func (p *addressParser) domainKind(offset int) tokenKind {
	token := p.at(offset)
	switch token.value {
	case "\u3002", "\uff0e", "\uff61":
		return '.'
	default:
		return token.kind
	}
}

func (p *addressParser) parseDomain() *InvalidEmail {
	if p.current().kind == tokenEnd {
		return p.failure(ReasonKindNoDomainPart, "")
	}
	p.position++
	start := p.current().start
	switch p.domainKind(0) {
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
	asciiBytes := 0
	hasTLD := false
	for p.current().kind != tokenEnd {
		var err *InvalidEmail
		switch p.domainKind(0) {
		case '(':
			err = p.parseComment(true)
			if err != nil {
				return err
			}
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
			if p.domainKind(1) == '.' {
				return p.failure(ReasonKindConsecutiveDot, "")
			}
			length, err := p.checkLabel(label.String())
			if err != nil {
				return err
			}
			asciiBytes += length + 1
			label.Reset()
			if p.domainKind(1) == '-' {
				p.position++
				return p.failure(ReasonKindDomainHyphened, "After DOT")
			}
			hasTLD = hasTLD || p.next().kind == tokenGeneric
		case '-':
			if p.domainKind(1) == '.' {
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

	length, err := p.checkLabel(label.String())
	if err != nil {
		return err
	}
	if !hasTLD {
		p.warn(WarningTLD)
	}
	switch p.domainKind(-1) {
	case '.':
		return p.failure(ReasonKindDotAtEnd, "")
	case '-':
		return invalidEmail(ReasonKindDomainHyphened, "-", "Hypen found at the end of the domain")
	}
	if err := p.saveDomain(start); err != nil {
		return err
	}
	if asciiBytes+length > maxDomainBytes {
		return p.failure(ReasonKindDomainTooLong, "")
	}
	return nil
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

func (p *addressParser) checkLabel(label string) (int, *InvalidEmail) {
	if len(label) > maxRawIDNALabelBytes {
		return 0, p.failure(ReasonKindLabelTooLong, "")
	}
	if containsNonASCII(label) || strings.HasPrefix(strings.ToLower(label), "xn--") {
		ascii, err := lookupIDNA.ToASCII(label)
		if err != nil || ascii == "" || strings.Contains(ascii, ".") {
			return 0, p.failure(ReasonKindExpectingATEXT, "Invalid IDNA label")
		}
		label = ascii
	}
	if len(label) > maxLabelBytes {
		return 0, p.failure(ReasonKindLabelTooLong, "")
	}
	return len(label), nil
}

func (p *addressParser) saveDomain(start int) *InvalidEmail {
	p.result.domain = p.input[start:]
	if len(p.result.domain) > maxDomainBytes {
		return p.failure(ReasonKindDomainTooLong, "")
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
