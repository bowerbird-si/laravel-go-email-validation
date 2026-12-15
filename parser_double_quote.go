package emailvalidation

import "strings"

func (p *addressParser) parseDoubleQuote() *InvalidEmail {
	if err := p.checkDQuote(); err != nil {
		return err
	}

	opening := p.current()
	for p.position++; ; p.position++ {
		switch p.current().kind {
		case '"':
			if p.next().kind != '@' {
				return p.failure(ReasonKindExpectingATEXT, "Expecting ATEXT between DQUOTE")
			}
			return nil
		case tokenEnd:
			return invalidEmail(ReasonKindUnclosedQuotedString, opening.value, "")
		case TokenNUL, '\r', '\n', '\t':
			return p.failure(ReasonKindExpectingATEXT, "Expecting ATEXT between DQUOTE")
		case TokenCRLF:
			if _, err := p.checkFold(); err != nil {
				return err
			}
			for horizontalSpace(p.next().kind) {
				p.position++
			}
		case '\\':
			switch p.next().kind {
			case tokenEnd:
				return invalidEmail(ReasonKindUnclosedQuotedString, opening.value, "")
			case TokenNUL, '\r', '\n', TokenCRLF:
				p.position++
				return p.failure(ReasonKindExpectingATEXT, "Expecting ATEXT between DQUOTE")
			default:
				p.position++
			}
		}
	}
}

func (p *addressParser) checkDQuote() *InvalidEmail {
	prev := p.previous()
	if p.next().kind == tokenGeneric && prev.kind == tokenGeneric {
		return p.failure(ReasonKindExpectingATEXT, "https://tools.ietf.org/html/rfc5322#section-3.2.4 - quoted string should be a unit")
	}
	after := p.current().start + len(p.current().value)
	if after >= len(p.input) || !strings.Contains(p.input[after:], `"`) {
		return p.failure(ReasonKindUnclosedQuotedString, "")
	}
	p.warn(WarningQuotedString, prev.value, p.current().value)
	return nil
}
