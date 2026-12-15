package emailvalidation

import "strings"

func (p *addressParser) parseDoubleQuote() *InvalidEmail {
	if err := p.checkDQuote(); err != nil {
		return err
	}

	setSpecialsWarning := true
	p.position++

	for p.current().kind != '"' && p.current().kind != tokenEnd {
		if setSpecialsWarning && isQuoteSpecial(p.current().kind) {
			p.warn(WarningCFWSWithFWS)
			setSpecialsWarning = false
		}
		if p.current().kind == '\\' && p.next().kind == '"' {
			p.position++
		}
		p.position++
		if !p.escaped() && isQuoteInvalid(p.current().kind) {
			return p.failure(ReasonKindExpectingATEXT, "Expecting ATEXT between DQUOTE")
		}
	}

	prev := p.previous()
	if prev.kind == '\\' {
		if err := p.checkDQuote(); err != nil {
			return err
		}
	}
	if p.next().kind != '@' && prev.kind != '\\' {
		return p.failure(ReasonKindExpectingATEXT, "Expecting ATEXT between DQUOTE")
	}
	return nil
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

func isQuoteSpecial(kind tokenKind) bool {
	return kind == '\r' || kind == '\t' || kind == '\n'
}

func isQuoteInvalid(kind tokenKind) bool {
	return kind == TokenNUL || kind == '\t' || kind == '\r' || kind == '\n'
}

func (p *addressParser) escaped() bool {
	return p.previous().kind == '\\' && p.current().kind != tokenGeneric
}
