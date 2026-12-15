package emailvalidation

import (
	"errors"
	"strings"
)

var (
	// ErrEmptyValidationList indicates that a conjunction needs at least one strategy.
	// PHP equivalent: Egulias\EmailValidator\Validation\Exception\EmptyValidationList.
	ErrEmptyValidationList = errors.New("empty validation list")
	// ErrInputTooLong indicates that input exceeded the configured byte limit.
	ErrInputTooLong = errors.New("email validation input too long")
	// ErrCommentDepthExceeded indicates that a comment nested past the configured limit.
	ErrCommentDepthExceeded = errors.New("email comment nesting limit exceeded")
	// ErrInvalidConfig indicates an invalid option or a missing validation strategy.
	ErrInvalidConfig = errors.New("invalid email validation configuration")
	// ErrDNSLookupFailed indicates a DNS backend failure.
	ErrDNSLookupFailed = errors.New("email DNS lookup failed")
)

// InvalidEmail is the structured error returned by a validation strategy.
// PHP equivalents: Egulias\EmailValidator\Result\InvalidEmail and MultipleErrors.
type InvalidEmail struct {
	Reason     Reason
	Token      string
	Reasons    []Reason
	IsMultiple bool
	cause      error
}

// Code returns the reason code, or zero for a multiple error.
// PHP equivalent: Egulias\EmailValidator\Result\InvalidEmail::code.
func (e *InvalidEmail) Code() ReasonCode {
	if e.IsMultiple {
		return 0
	}
	return e.Reason.Code
}

// Description returns the upstream diagnostic format. It can contain input tokens.
// PHP equivalent: Egulias\EmailValidator\Result\InvalidEmail::description.
func (e *InvalidEmail) Description() string {
	if !e.IsMultiple {
		return e.Reason.Description + " in char " + e.Token
	}
	var description strings.Builder
	for _, reason := range e.Reasons {
		description.WriteString(reason.Description)
		description.WriteByte('\n')
	}
	return description.String()
}

// Error implements error by returning Description.
func (e *InvalidEmail) Error() string { return e.Description() }

// Unwrap exposes a sentinel or joined causes for errors.Is.
func (e *InvalidEmail) Unwrap() error { return e.cause }

func invalidEmail(kind ReasonKind, token, detail string) *InvalidEmail {
	result := &InvalidEmail{Reason: newReason(kind, detail), Token: token}
	switch kind {
	case ReasonKindInputTooLong:
		result.cause = ErrInputTooLong
	case ReasonKindCommentDepthExceeded:
		result.cause = ErrCommentDepthExceeded
	case ReasonKindUnableToGetDNSRecord:
		result.cause = ErrDNSLookupFailed
	}
	return result
}

func invalidConfig() Result {
	err := invalidEmail(ReasonKindExceptionFound, "", ErrInvalidConfig.Error())
	err.cause = ErrInvalidConfig
	return Result{err: err}
}
