package emailvalidation

import (
	"fmt"
	"strings"
)

const (
	// DefaultMaxInputBytes is the maximum input length before parsing begins.
	DefaultMaxInputBytes = 4096
	// DefaultMaxCommentDepth is the maximum number of nested RFC comments.
	DefaultMaxCommentDepth = 64
)

const (
	maxLocalBytes  = 64
	maxEmailBytes  = 254
	maxDomainBytes = 253
	maxLabelBytes  = 63
)

type parserConfig struct {
	maxInputBytes   int
	maxCommentDepth int
}

// ParserOption configures ParseEmail, ParseMessageID, and the RFC strategies.
type ParserOption func(*parserConfig)

// WithMaxInputBytes sets the input limit in bytes. Use a positive limit,
// for example WithMaxInputBytes(1024).
func WithMaxInputBytes(limit int) ParserOption {
	return func(config *parserConfig) { config.maxInputBytes = limit }
}

// WithMaxCommentDepth sets the nesting limit. Use a positive depth,
// for example WithMaxCommentDepth(8).
func WithMaxCommentDepth(limit int) ParserOption {
	return func(config *parserConfig) { config.maxCommentDepth = limit }
}

func parserOptions(opts []ParserOption) parserConfig {
	config := parserConfig{DefaultMaxInputBytes, DefaultMaxCommentDepth}
	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}
	return config
}

// ParseEmail validates RFC email syntax and returns the parsed parts and warnings.
// PHP equivalent: Egulias\EmailValidator\EmailParser::parse.
func ParseEmail(email string, opts ...ParserOption) Result {
	return parseAddress(email, parserOptions(opts), parseRFC)
}

type addressParser struct {
	input     string
	tokens    []token
	position  int
	config    parserConfig
	messageID bool
	result    Result
}

type parserMode uint8

const (
	parseRFC parserMode = iota
	parseStrict
	parseMessageID
)

func parseAddress(input string, config parserConfig, mode parserMode) Result {
	switch {
	case config.maxInputBytes <= 0 || config.maxCommentDepth <= 0:
		return invalidConfig()
	case len(input) > config.maxInputBytes:
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	}

	if mode != parseRFC {
		if i := strings.IndexAny(input, "\r\n"); i >= 0 {
			kind, token := ReasonKindExpectingCTEXT, input[i:i+1]
			if token == "\r" {
				kind = ReasonKindCRNoLF
				if strings.HasPrefix(input[i:], "\r\n") {
					kind, token = ReasonKindExpectingCTEXT, "\r\n"
				}
			}
			return Result{err: invalidEmail(kind, token, "")}
		}
	}

	hasNUL := strings.IndexByte(input, 0) >= 0
	if hasNUL && mode == parseStrict {
		return Result{err: invalidEmail(ReasonKindExpectingATEXT, "\x00", "Invalid token found")}
	}
	p := addressParser{input: input, tokens: lex(input), config: config, messageID: mode == parseMessageID}
	for _, token := range p.tokens {
		if token.kind == TokenInvalid {
			return Result{err: invalidEmail(ReasonKindExpectingATEXT, "", "Invalid tokens found")}
		}
	}

	if p.current().kind == '@' {
		p.result.err = p.failure(ReasonKindNoLocalPart, "")
		return p.result
	}

	p.result.err = p.parseLocal()
	if p.result.err == nil {
		p.result.err = p.parseDomain()
	}
	// Reject NUL centrally even if a parser branch skipped its token. Specific
	// diagnostics, such as DTEXT in domain literals, take precedence.
	if hasNUL && p.result.err == nil {
		p.result.err = invalidEmail(ReasonKindExpectingATEXT, "\x00", "Invalid token found")
	}
	if len(p.result.local)+1+len(p.result.domain) > maxEmailBytes {
		p.warn(WarningEmailTooLong)
	}
	return p.result
}

func (p *addressParser) at(offset int) token {
	index := p.position + offset
	if index < 0 || index >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[index]
}

func (p *addressParser) current() token  { return p.at(0) }
func (p *addressParser) previous() token { return p.at(-1) }
func (p *addressParser) next() token     { return p.at(1) }

func (p *addressParser) failure(kind ReasonKind, detail string) *InvalidEmail {
	return invalidEmail(kind, p.current().value, detail)
}

func (p *addressParser) warn(code WarningCode, args ...any) {
	warning := warningDefinitions[code]
	if len(args) != 0 {
		warning.Message = fmt.Sprintf(warning.Message, args...)
	}
	p.result.addWarning(warning)
}
