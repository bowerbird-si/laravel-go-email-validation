package laravelemail

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-email-validation"
	laravel "go.laravel.com"
)

var _ laravel.Package = (*Package)(nil)

// Package registers shared email validation services, like a PHP Laravel
// service provider.
type Package struct {
	configure []func(*Config)
}

// New creates a [Package]. It reads EMAIL_VALIDATION_* settings from the
// application environment, then calls the configuration callbacks in order.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates the configuration and registers the shared validator and settings.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelemail: package is nil; construct it with New")
	}
	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laravelemail: %w", err)
	}
	for _, configure := range p.configure {
		if configure != nil {
			configure(&cfg)
		}
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("laravelemail: %w", err)
	}
	cfg.DefaultModes, _ = normalizeModes(cfg.DefaultModes)
	app.Services(&service{config: cfg, validator: emailvalidation.New()})
	return nil
}

type service struct {
	config    Config
	validator *emailvalidation.Validator
}

func serviceFrom(ctx context.Context) (svc *service) {
	// ServicesOf panics when an optional package or application scope is absent.
	// Keep recovery confined to those two lookup failures.
	defer func() {
		if recovered := recover(); recovered != nil {
			msg, ok := recovered.(string)
			if !ok || (!strings.HasPrefix(msg, "laravel.ServicesOf needs the application's context,") &&
				!strings.HasPrefix(msg, "laravel: the application has no services of type *laravelemail.service:")) {
				panic(recovered)
			}
		}
	}()
	return laravel.ServicesOf[*service](ctx)
}

// From returns the application's shared validator (PHP's
// Egulias\EmailValidator\EmailValidator), or a new validator outside [Package].
func From(ctx context.Context) *emailvalidation.Validator {
	if svc := serviceFrom(ctx); svc != nil {
		return svc.validator
	}
	return emailvalidation.New()
}

// ConfigFrom returns a copy of the application's settings, or [DefaultConfig]
// when no email validation package is registered.
func ConfigFrom(ctx context.Context) Config {
	if svc := serviceFrom(ctx); svc != nil {
		cfg := svc.config
		cfg.DefaultModes = slices.Clone(cfg.DefaultModes)
		return cfg
	}
	return DefaultConfig()
}

// DefaultRule binds the application's default email rule settings to a
// [ValidationRule]. Outside [Package] it binds [DefaultConfig].
func DefaultRule(ctx context.Context) ValidationRule {
	svc := serviceFrom(ctx)
	if svc == nil {
		svc = &service{config: DefaultConfig(), validator: emailvalidation.New()}
	}
	return ValidationRule{service: svc}
}
