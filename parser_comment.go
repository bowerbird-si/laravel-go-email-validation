package emailvalidation

import "strings"

func (p *addressParser) parseComment(domain bool) *InvalidEmail {
	opening := p.current()
	if opening.kind == ')' {
		return p.failure(ReasonKindUnOpenedComment, "")
	}
	if opening.kind == '(' {
		after := opening.start + len(opening.value)
		if after >= len(p.input) || !strings.Contains(p.input[after:], ")") {
			return p.failure(ReasonKindUnclosedComment, "")
		}
	}

	p.warn(WarningComment)
	depth := 1
	for {
		switch p.current().kind {
		case TokenNUL, '\r', '\n':
			return p.failure(ReasonKindExpectingCTEXT, "")
		case TokenCRLF:
			if _, err := p.checkFold(); err != nil {
				return err
			}
		}
		if domain {
			if depth == 0 && p.domainKind(1) == '.' {
				break
			}
		} else {
			if p.next().kind == '@' {
				break
			}
		}
		if p.next().kind == '(' {
			depth++
			if depth > p.config.maxCommentDepth {
				return p.failure(ReasonKindCommentDepthExceeded, "")
			}
		}
		if p.current().kind == '\\' && (horizontalSpace(p.next().kind) || p.next().kind == 127) {
			p.warn(WarningQuotedPart, p.previous().kind, p.current().kind)
		}
		if p.next().kind == ')' {
			depth--
			if depth < 0 {
				p.position++
				return p.failure(ReasonKindUnOpenedComment, "")
			}
		}
		if p.next().kind == tokenEnd {
			break
		}
		p.position++
	}

	if depth >= 1 {
		return p.failure(ReasonKindUnclosedComment, "")
	}
	return p.finishComment(domain)
}

func (p *addressParser) finishComment(domain bool) *InvalidEmail {
	if domain {
		if p.domainKind(1) != '.' {
			return p.failure(ReasonKindExpectingATEXT, "DOT not found near CLOSEPARENTHESIS")
		}
		return nil
	}

	if p.next().kind != '@' {
		return p.failure(ReasonKindExpectingATEXT, "ATEX is not expected after closing comments")
	}
	p.warn(WarningCFWSNearAt)
	return nil
}
