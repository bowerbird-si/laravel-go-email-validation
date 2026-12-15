package emailvalidation

import "context"

// Validator applies a strategy with a byte limit. A Validator is safe for
// concurrent use with concurrent-safe strategies.
// PHP equivalent: Egulias\EmailValidator\EmailValidator.
type Validator struct {
	config validatorConfig
}

type validatorConfig struct {
	maxInputBytes   int
	hasInvalidLimit bool
}

// Option configures a Validator.
type Option func(*validatorConfig)

// WithValidatorMaxInputBytes sets the Validator byte limit. For example,
// New(WithValidatorMaxInputBytes(1024)) checks size before evaluating a strategy.
func WithValidatorMaxInputBytes(limit int) Option {
	return func(config *validatorConfig) {
		config.maxInputBytes = limit
		config.hasInvalidLimit = limit <= 0
	}
}

// New constructs a Validator using DefaultMaxInputBytes unless configured otherwise.
// PHP equivalent: Egulias\EmailValidator\EmailValidator::__construct.
func New(opts ...Option) *Validator {
	config := validatorConfig{maxInputBytes: DefaultMaxInputBytes}
	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}
	return &Validator{config: config}
}

// Validate evaluates a strategy with a background context.
func (v *Validator) Validate(email string, strategy Validation) Result {
	return v.ValidateContext(context.Background(), email, strategy)
}

// ValidateContext evaluates a strategy with the supplied context.
func (v *Validator) ValidateContext(ctx context.Context, email string, strategy Validation) Result {
	if strategy == nil || v.config.hasInvalidLimit {
		return invalidConfig()
	}
	limit := v.config.maxInputBytes
	if limit == 0 {
		limit = DefaultMaxInputBytes
	}
	if len(email) > limit {
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	}
	return strategy.Validate(ctx, email)
}

// IsValid reports whether a strategy accepts the email.
// PHP equivalent: Egulias\EmailValidator\EmailValidator::isValid.
func (v *Validator) IsValid(email string, strategy Validation) bool {
	return v.Validate(email, strategy).IsValid()
}

// IsValidContext reports whether a strategy accepts the email with the supplied context.
func (v *Validator) IsValidContext(ctx context.Context, email string, strategy Validation) bool {
	return v.ValidateContext(ctx, email, strategy).IsValid()
}
