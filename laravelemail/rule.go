package laravelemail

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-email-validation"
	"go.laravel.com/validation"
)

const maxEmailBytes = 254

// Mode identifies one of PHP Laravel's email rule parameters.
type Mode string

const (
	// ModeRFC is PHP Laravel's email:rfc syntax check.
	ModeRFC Mode = "rfc"
	// ModeStrict is PHP Laravel's email:strict syntax check, which rejects RFC warnings.
	ModeStrict Mode = "strict"
	// ModeDNS is PHP Laravel's email:dns domain check.
	ModeDNS Mode = "dns"
	// ModeSpoof is PHP Laravel's email:spoof check for Unicode spoofing.
	ModeSpoof Mode = "spoof"
	// ModeFilter is PHP Laravel's email:filter syntax check.
	ModeFilter Mode = "filter"
	// ModeFilterUnicode is PHP Laravel's email:filter_unicode syntax check.
	ModeFilterUnicode Mode = "filter_unicode"
)

// ErrUnknownMode identifies an unrecognized PHP Laravel email rule parameter.
var ErrUnknownMode = errors.New("unknown email validation mode")

// ParseModes parses the comma-separated parameters of PHP Laravel's email
// rule. It trims whitespace and keeps the first occurrence of each mode.
// A blank spec returns rfc. An unknown mode wraps [ErrUnknownMode].
func ParseModes(spec string) ([]Mode, error) {
	var modes []Mode
	if strings.TrimSpace(spec) != "" {
		for item := range strings.SplitSeq(spec, ",") {
			modes = append(modes, Mode(strings.TrimSpace(item)))
		}
	}
	return normalizeModes(modes)
}

func normalizeModes(modes []Mode) ([]Mode, error) {
	if len(modes) == 0 {
		return []Mode{ModeRFC}, nil
	}
	var normalized []Mode
	for _, mode := range modes {
		switch mode {
		case ModeRFC, ModeStrict, ModeDNS, ModeSpoof, ModeFilter, ModeFilterUnicode:
			if !slices.Contains(normalized, mode) {
				normalized = append(normalized, mode)
			}
		default:
			return nil, fmt.Errorf("%w: %q", ErrUnknownMode, mode)
		}
	}
	return normalized, nil
}

var _ validation.Rule = ValidationRule{}

// ValidationRule implements PHP Laravel's email rule. The zero value uses
// the application defaults, or rfc in standalone validation. Builder methods
// return copies that can be used independently.
type ValidationRule struct {
	modes     []Mode
	service   *service
	resolver  emailvalidation.DNSResolver
	invisible *bool
	targets   emailvalidation.SpoofOption
	stop      bool
	message   *string
}

// Rule creates the equivalent of PHP Laravel's email rule or Rule::email().
// With no explicit modes it uses the registered defaults, falling back to rfc.
func Rule(modes ...Mode) ValidationRule {
	return ValidationRule{modes: slices.Clone(modes)}
}

// FromSpec creates a rule from PHP Laravel's email rule parameters. A blank
// spec explicitly selects rfc.
func FromSpec(spec string) (ValidationRule, error) {
	modes, err := ParseModes(spec)
	return ValidationRule{modes: modes}, err
}

// RFC adds PHP Laravel's rfc mode.
func (r ValidationRule) RFC() ValidationRule { return r.withMode(ModeRFC) }

// Strict adds PHP Laravel's strict mode, like Rule::email()->rfcCompliant(strict: true).
func (r ValidationRule) Strict() ValidationRule { return r.withMode(ModeStrict) }

// DNS adds PHP Laravel's dns mode, like Rule::email()->validateMxRecord().
func (r ValidationRule) DNS() ValidationRule { return r.withMode(ModeDNS) }

// Spoof adds PHP Laravel's spoof mode, like Rule::email()->preventSpoofing().
func (r ValidationRule) Spoof() ValidationRule { return r.withMode(ModeSpoof) }

// Filter adds PHP Laravel's filter mode.
func (r ValidationRule) Filter() ValidationRule { return r.withMode(ModeFilter) }

// FilterUnicode adds PHP Laravel's filter_unicode mode.
func (r ValidationRule) FilterUnicode() ValidationRule { return r.withMode(ModeFilterUnicode) }

func (r ValidationRule) withMode(mode Mode) ValidationRule {
	if !slices.Contains(r.modes, mode) {
		r.modes = append(slices.Clone(r.modes), mode)
	}
	return r
}

// Resolver supplies the resolver for this rule's DNS strategy. Nil restores
// the application's resolver or the built-in network resolver.
func (r ValidationRule) Resolver(resolver emailvalidation.DNSResolver) ValidationRule {
	r.resolver = resolver
	return r
}

// InvisibleCheck controls additional invisible character checks in spoof mode.
func (r ValidationRule) InvisibleCheck(enabled bool) ValidationRule {
	r.invisible = &enabled
	return r
}

// ConfusableTargets sets protected addresses for the spoof strategy. An empty
// list clears the protected addresses.
func (r ValidationRule) ConfusableTargets(targets ...string) ValidationRule {
	r.targets = emailvalidation.WithConfusableTargets(targets...)
	return r
}

// StopOnError skips subsequent strategies on failure when enabled, like
// Egulias's MultipleValidationWithAnd::STOP_ON_ERROR in PHP.
func (r ValidationRule) StopOnError(enabled bool) ValidationRule {
	r.stop = enabled
	return r
}

// Message sets the failure template (for example, "Enter a valid :attribute.").
// An empty template restores the framework's default email message.
func (r ValidationRule) Message(text string) ValidationRule {
	r.message = &text
	return r
}

// Validate checks the field using PHP Laravel's validateEmail behavior.
// The framework skips missing, null, and blank fields for non-implicit rules;
// direct calls to Validate fail closed on nil, non-string, or blank inputs.
func (r ValidationRule) Validate(ctx context.Context, field validation.Field) error {
	svc := r.service
	if svc == nil {
		svc = serviceFrom(ctx)
	}
	cfg := DefaultConfig()
	if svc != nil {
		cfg = svc.config
	}
	message := cfg.Message
	if r.message != nil {
		message = *r.message
	}
	failure := &validation.Failure{Rule: "email", Message: message}

	value := reflect.ValueOf(field.Value)
	if !value.IsValid() || value.Kind() != reflect.String {
		return failure
	}
	address := value.String()
	if len(address) > maxEmailBytes || strings.ContainsAny(address, "\r\n\x00") || strings.TrimSpace(address) == "" {
		return failure
	}

	modes := r.modes
	if len(modes) == 0 {
		modes = cfg.DefaultModes
	}
	modes, err := normalizeModes(modes)
	if err != nil {
		return failure
	}

	strategies := make([]emailvalidation.Validation, 0, len(modes))
	for _, mode := range modes {
		strategies = append(strategies, r.strategy(mode, cfg))
	}
	multipleMode := emailvalidation.AllowAllErrors
	if r.stop {
		multipleMode = emailvalidation.StopOnError
	}
	combined, err := emailvalidation.NewMultipleValidationWithAnd(strategies, multipleMode)
	if err != nil || !combined.Validate(ctx, address).IsValid() {
		return failure
	}
	return nil
}

func (r ValidationRule) strategy(mode Mode, cfg Config) emailvalidation.Validation {
	switch mode {
	case ModeRFC:
		return emailvalidation.NewRFCValidation()
	case ModeStrict:
		return emailvalidation.NewNoRFCWarningsValidation()
	case ModeDNS:
		resolver := r.resolver
		if resolver == nil {
			resolver = cfg.Resolver
		}
		if resolver == nil {
			resolver = emailvalidation.NetDNSResolver{Timeout: cfg.DNSTimeout}
		}
		return emailvalidation.NewDNSCheckValidation(resolver, emailvalidation.WithMaxDNSLookups(cfg.MaxDNSLookups))
	case ModeSpoof:
		invisible := cfg.InvisibleCheck
		if r.invisible != nil {
			invisible = *r.invisible
		}
		return emailvalidation.NewSpoofCheckValidation(emailvalidation.WithInvisibleCheck(invisible), r.targets)
	case ModeFilter:
		return emailvalidation.NewFilterValidation()
	case ModeFilterUnicode:
		return emailvalidation.NewFilterUnicodeValidation()
	}
	return nil
}
