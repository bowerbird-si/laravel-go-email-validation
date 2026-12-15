package emailvalidation

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind int

const (
	tokenEnd tokenKind = -1
	// TokenNUL represents a zero byte in the input.
	// PHP equivalent: Egulias\EmailValidator\EmailLexer::C_NUL.
	TokenNUL tokenKind = 0
	// TokenIPv6Tag represents the case-sensitive IPv6 literal tag.
	// PHP equivalent: Egulias\EmailValidator\EmailLexer::S_IPV6TAG.
	TokenIPv6Tag tokenKind = 301
	// TokenInvalid represents invalid UTF-8 or an unrecognized symbol or control.
	// PHP equivalent: Egulias\EmailValidator\EmailLexer::INVALID.
	TokenInvalid tokenKind = 302
	// TokenCRLF represents a carriage return followed by a line feed.
	// PHP equivalent: Egulias\EmailValidator\EmailLexer::CRLF.
	TokenCRLF tokenKind = 1310
	// TokenDoubleColon represents two consecutive colons.
	// PHP equivalent: Egulias\EmailValidator\EmailLexer::S_DOUBLECOLON.
	TokenDoubleColon         tokenKind = 5858
	tokenGeneric             tokenKind = 300
	tokenInvertedQuestion    tokenKind = 168
	tokenInvertedExclamation tokenKind = 173
)

type token struct {
	kind  tokenKind
	value string
	start int
}

// lex follows the catchable pattern priority of Egulias\EmailValidator\EmailLexer.
func lex(input string) []token {
	var tokens []token
	for start := 0; start < len(input); {
		kind, width := scanToken(input[start:])
		end := start + width
		tokens = append(tokens, token{kind: kind, value: input[start:end], start: start})
		start = end
	}
	return append(tokens, token{kind: tokenEnd, start: len(input)})
}

func scanToken(input string) (tokenKind, int) {
	first := input[0]
	switch {
	case asciiLetter(first):
		end := 1
		for end < len(input) && asciiLetter(input[end]) {
			end++
		}
		if end < len(input) && (input[end] == '4' || input[end] == '6') {
			end++
		}
		if input[:end] == "IPv6" {
			return TokenIPv6Tag, end
		}
		return tokenGeneric, end
	case first >= utf8.RuneSelf:
		char, size := utf8.DecodeRuneInString(input)
		switch char {
		case '¡':
			return tokenInvertedExclamation, size
		case '¿':
			return tokenInvertedQuestion, size
		}
		if (char == utf8.RuneError && size == 1) || unicode.IsSymbol(char) ||
			(!unicode.IsGraphic(char) && !unicode.Is(unicode.Zl, char) && !unicode.Is(unicode.Zp, char)) {
			return TokenInvalid, size
		}
		return tokenGeneric, size
	case asciiDigit(first):
		end := 1
		for end < len(input) && asciiDigit(input[end]) {
			end++
		}
		return tokenGeneric, end
	case strings.HasPrefix(input, "\r\n"):
		return TokenCRLF, 2
	case strings.HasPrefix(input, "::"):
		return TokenDoubleColon, 2
	case first == 0 || first == '\t' || first == '\r' || first == '\n' || first >= ' ' && first < 127:
		return tokenKind(first), 1
	default:
		return TokenInvalid, 1
	}
}

func asciiLetter(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func asciiDigit(char byte) bool { return char >= '0' && char <= '9' }
