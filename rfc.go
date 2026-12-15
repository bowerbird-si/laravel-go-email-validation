package emailvalidation

import (
	"context"
	"strings"
)

// RFCValidation validates RFC email syntax and collects warnings.
// PHP equivalent: Egulias\EmailValidator\Validation\RFCValidation.
type RFCValidation struct {
	config parserConfig
}

// NewRFCValidation constructs an RFCValidation strategy with optional parser limits.
// PHP equivalent: Egulias\EmailValidator\Validation\RFCValidation.
func NewRFCValidation(opts ...ParserOption) *RFCValidation {
	return &RFCValidation{config: parserOptions(opts)}
}

// Validate parses an email and reports syntax errors and warnings.
// PHP equivalent: Egulias\EmailValidator\Validation\RFCValidation::isValid.
func (v *RFCValidation) Validate(_ context.Context, email string) Result {
	return parseAddress(email, v.config, parseRFC)
}

// NoRFCWarningsValidation requires RFC syntax without warnings.
// PHP equivalent: Egulias\EmailValidator\Validation\NoRFCWarningsValidation.
type NoRFCWarningsValidation struct {
	config parserConfig
}

// NewNoRFCWarningsValidation constructs a strict RFC strategy with optional parser limits.
// PHP equivalent: Egulias\EmailValidator\Validation\NoRFCWarningsValidation.
func NewNoRFCWarningsValidation(opts ...ParserOption) *NoRFCWarningsValidation {
	return &NoRFCWarningsValidation{config: parserOptions(opts)}
}

// Validate parses an email and fails if parsing produces any warning.
// PHP equivalent: Egulias\EmailValidator\Validation\NoRFCWarningsValidation::isValid.
func (v *NoRFCWarningsValidation) Validate(_ context.Context, email string) Result {
	result := parseAddress(email, v.config, parseStrict)
	if result.IsValid() && result.HasWarnings() {
		result.err = invalidEmail(ReasonKindRFCWarnings, "", "")
	}
	return result
}

// MessageIDValidation validates the id-left and id-right of RFC message identifiers.
// PHP equivalent: Egulias\EmailValidator\Validation\MessageIDValidation.
type MessageIDValidation struct {
	config parserConfig
}

// NewMessageIDValidation constructs a message ID strategy with optional parser limits.
// PHP equivalent: Egulias\EmailValidator\Validation\MessageIDValidation.
func NewMessageIDValidation(opts ...ParserOption) *MessageIDValidation {
	return &MessageIDValidation{config: parserOptions(opts)}
}

// Validate parses an unbracketed message identifier.
// PHP equivalent: Egulias\EmailValidator\Validation\MessageIDValidation::isValid.
func (v *MessageIDValidation) Validate(_ context.Context, id string) Result {
	if len(id) <= v.config.maxInputBytes && v.config.maxCommentDepth > 0 && strings.IndexByte(id, 0) >= 0 {
		return Result{err: invalidEmail(ReasonKindExpectingATEXT, "\x00", "Invalid token found")}
	}
	return parseAddress(id, v.config, parseMessageID)
}
