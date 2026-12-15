package emailvalidation

func horizontalSpace(kind tokenKind) bool { return kind == ' ' || kind == '\t' }

func (p *addressParser) parseFWS() *InvalidEmail {
	if p.escaped() {
		return nil
	}
	kind, next, prev := p.current().kind, p.next().kind, p.previous().kind
	switch kind {
	case TokenCRLF:
		if !horizontalSpace(next) {
			return p.failure(ReasonKindCRLFX2, "")
		}
	case '\r':
		return p.failure(ReasonKindCRNoLF, "")
	case ' ', '\t', '\n':
	default:
		return nil
	}

	if next == tokenGeneric && prev != '@' {
		return p.failure(ReasonKindAtextAfterCFWS, "")
	}
	if kind == '\n' || kind == TokenNUL {
		return p.failure(ReasonKindExpectingCTEXT, "")
	}
	if next == '@' || prev == '@' {
		p.warn(WarningCFWSNearAt)
	} else {
		p.warn(WarningCFWSWithFWS)
	}
	return nil
}

// checkFold verifies that a CRLF introduces whitespace in domain literals.
func (p *addressParser) checkFold() (tokenKind, *InvalidEmail) {
	next := p.next().kind
	if !horizontalSpace(next) {
		return next, p.failure(ReasonKindCRLFX2, "")
	}
	return next, nil
}
