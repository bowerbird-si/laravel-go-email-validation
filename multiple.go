package emailvalidation

import (
	"context"
	"errors"
	"slices"
)

// MultipleMode controls how a conjunction behaves after a failure.
type MultipleMode int

const (
	// StopOnError skips subsequent strategies after the first failure.
	// PHP equivalent: Egulias\EmailValidator\Validation\MultipleValidationWithAnd::STOP_ON_ERROR.
	StopOnError MultipleMode = iota
	// AllowAllErrors runs every strategy and accumulates their findings.
	// PHP equivalent: Egulias\EmailValidator\Validation\MultipleValidationWithAnd::ALLOW_ALL_ERRORS.
	AllowAllErrors
)

// MultipleValidationWithAnd requires all its strategies to accept the input.
// PHP equivalent: Egulias\EmailValidator\Validation\MultipleValidationWithAnd.
type MultipleValidationWithAnd struct {
	validations []Validation
	mode        MultipleMode
}

// NewMultipleValidationWithAnd copies the strategies and sets the error mode.
// The default mode is AllowAllErrors.
// PHP equivalent: Egulias\EmailValidator\Validation\MultipleValidationWithAnd::__construct.
func NewMultipleValidationWithAnd(validations []Validation, mode ...MultipleMode) (*MultipleValidationWithAnd, error) {
	if len(validations) == 0 {
		return nil, ErrEmptyValidationList
	}
	if len(mode) > 1 || len(mode) == 1 && mode[0] != StopOnError && mode[0] != AllowAllErrors {
		return nil, ErrInvalidConfig
	}
	for _, validation := range validations {
		if validation == nil {
			return nil, ErrInvalidConfig
		}
	}

	combined := &MultipleValidationWithAnd{validations: slices.Clone(validations), mode: AllowAllErrors}
	if len(mode) == 1 {
		combined.mode = mode[0]
	}
	return combined, nil
}

// Validate evaluates the configured strategies in order.
// PHP equivalent: Egulias\EmailValidator\Validation\MultipleValidationWithAnd::isValid.
func (v *MultipleValidationWithAnd) Validate(ctx context.Context, email string) Result {
	if len(v.validations) == 0 {
		return invalidConfig()
	}
	var result Result
	var reasons []Reason
	var causes []error
	type reasonKey struct {
		kind ReasonKind
		code ReasonCode
	}
	seen := make(map[reasonKey]bool)
	for _, strategy := range v.validations {
		current := strategy.Validate(ctx, email)
		for _, warning := range current.warnings {
			result.addWarning(warning)
		}
		if result.local == "" && result.domain == "" {
			result.local, result.domain = current.local, current.domain
		}
		if current.IsValid() {
			continue
		}
		findings := current.err.Reasons
		if !current.err.IsMultiple || len(findings) == 0 {
			findings = []Reason{current.err.Reason}
		}
		for _, reason := range findings {
			key := reasonKey{reason.Kind, reason.Code}
			if !seen[key] {
				reasons = append(reasons, reason)
				seen[key] = true
			}
		}
		causes = append(causes, current.err.Unwrap())
		if v.mode == StopOnError {
			break
		}
	}
	if len(reasons) != 0 {
		result.err = &InvalidEmail{Reason: reasons[0], Reasons: reasons, IsMultiple: true, cause: errors.Join(causes...)}
	}
	return result
}
