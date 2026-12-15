package emailvalidation

// ParseMessageID validates an unbracketed RFC message identifier and returns its parts.
// PHP equivalent: Egulias\EmailValidator\MessageIDParser::parse.
func ParseMessageID(id string, opts ...ParserOption) Result {
	return parseAddress(id, parserOptions(opts), parseMessageID)
}

func validIDRightToken(kind tokenKind) bool {
	switch kind {
	case '"', '\'', '`', ';', '>', '<', TokenNUL, '@':
		return false
	default:
		return true
	}
}
