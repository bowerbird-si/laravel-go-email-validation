package emailvalidation

import "context"

// Version is the version of the emailvalidation module.
const Version = "0.1.0"

// Validation is a stateless email validation strategy. Implementations shared
// by concurrent callers must support concurrent calls.
// PHP equivalent: Egulias\EmailValidator\Validation\EmailValidation.
type Validation interface {
	// Validate evaluates email under the strategy's rules.
	Validate(ctx context.Context, email string) Result
}
