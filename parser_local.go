package emailvalidation

func (p *addressParser) parseLocal() *InvalidEmail {
	for p.current().kind != '@' && p.current().kind != tokenEnd {
		switch p.current().kind {
		case '.':
			if p.position == 0 {
				return p.failure(ReasonKindDotAtStart, "")
			}
			switch p.next().kind {
			case '.':
				return p.failure(ReasonKindConsecutiveDot, "")
			case '@':
				return p.failure(ReasonKindDotAtEnd, "")
			}
		case '"':
			if err := p.parseDoubleQuote(); err != nil {
				return err
			}
		case '(', ')':
			if p.messageID {
				return p.failure(ReasonKindCommentsInIDRight, "")
			}
			if err := p.parseComment(false); err != nil {
				return err
			}
		case '\\':
			if p.next().kind == tokenGeneric {
				return p.failure(ReasonKindExpectingATEXT, "Found ATOM after escaping")
			}
		case ',', '[', ']', '<', '>', ':', ';', TokenNUL, TokenDoubleColon:
			return p.failure(ReasonKindExpectingATEXT, "Invalid token found")
		default:
			if err := p.parseFWS(); err != nil {
				return err
			}
		}

		p.position++
	}

	p.result.local = p.input[:p.current().start]
	if len(p.result.local) > maxLocalBytes {
		p.warn(WarningLocalTooLong)
	}
	return nil
}
