package emailvalidation

func horizontalSpace(kind tokenKind) bool { return kind == ' ' || kind == '\t' }

func (p *addressParser) parseFWS() *InvalidEmail {
	kind, next, prev := p.current().kind, p.next().kind, p.previous().kind
	switch kind {
	case TokenCRLF:
		if !horizontalSpace(next) {
			return p.failure(ReasonKindCRLFX2, "")
		}
	case '\r':
		return p.failure(ReasonKindCRNoLF, "")
	case '\n':
		if next == tokenGeneric && prev != '@' {
			return p.failure(ReasonKindAtextAfterCFWS, "")
		}
		return p.failure(ReasonKindExpectingCTEXT, "")
	case ' ', '\t':
		if prev == '\\' {
			return nil
		}
	default:
		return nil
	}

	if next == tokenGeneric && prev != '@' {
		return p.failure(ReasonKindAtextAfterCFWS, "")
	}
	if next == '@' || prev == '@' {
		p.warn(WarningCFWSNearAt)
	} else {
		p.warn(WarningCFWSWithFWS)
	}
	return nil
}

// checkFold verifies that a CRLF is followed by horizontal whitespace.
func (p *addressParser) checkFold() (tokenKind, *InvalidEmail) {
	next := p.next().kind
	if !horizontalSpace(next) {
		return next, p.failure(ReasonKindCRLFX2, "")
	}
	return next, nil
}
