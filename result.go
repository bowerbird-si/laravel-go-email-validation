package emailvalidation

import "slices"

// Result is an immutable validation outcome. Its zero value is valid with no findings.
// PHP equivalent: Egulias\EmailValidator\Result\Result.
type Result struct {
	err      *InvalidEmail
	warnings []Warning
	local    string
	domain   string
}

// NewResult constructs a result for a custom Validation. For example, NewResult(nil)
// reports success. The result owns copies of the error and any warnings.
func NewResult(err *InvalidEmail, warnings ...Warning) Result {
	result := Result{err: cloneInvalidEmail(err)}
	for _, warning := range warnings {
		result.addWarning(warning)
	}
	return result
}

// IsValid reports whether validation succeeded.
// PHP equivalent: Egulias\EmailValidator\Result\Result::isValid.
func (r Result) IsValid() bool { return r.err == nil }

// IsInvalid reports whether validation failed.
// PHP equivalent: Egulias\EmailValidator\Result\Result::isInvalid.
func (r Result) IsInvalid() bool { return r.err != nil }

// Error returns a copy of the validation error, or nil on success. Use the
// error's Reason.Kind or Reasons' Kind values for public responses and logs.
// PHP equivalent: Egulias\EmailValidator\Validation\EmailValidation::getError.
func (r Result) Error() *InvalidEmail { return cloneInvalidEmail(r.err) }

// Warnings returns a copy of the warnings in their first appearance order.
// PHP equivalent: Egulias\EmailValidator\Validation\EmailValidation::getWarnings.
func (r Result) Warnings() []Warning { return slices.Clone(r.warnings) }

// HasWarnings reports whether validation produced any warnings.
func (r Result) HasWarnings() bool { return len(r.warnings) != 0 }

// HasWarning reports whether validation produced the given warning code.
func (r Result) HasWarning(code WarningCode) bool {
	return slices.ContainsFunc(r.warnings, func(w Warning) bool { return w.Code == code })
}

// LocalPart returns the parsed local part, if available.
// PHP equivalent: Egulias\EmailValidator\EmailParser::getLocalPart.
func (r Result) LocalPart() string { return r.local }

// DomainPart returns the parsed domain part, if available.
// PHP equivalent: Egulias\EmailValidator\EmailParser::getDomainPart.
func (r Result) DomainPart() string { return r.domain }

func (r *Result) addWarning(w Warning) {
	if !r.HasWarning(w.Code) {
		r.warnings = append(r.warnings, w)
	}
}

func cloneInvalidEmail(err *InvalidEmail) *InvalidEmail {
	if err == nil {
		return nil
	}
	copy := *err
	copy.Reasons = slices.Clone(err.Reasons)
	return &copy
}
