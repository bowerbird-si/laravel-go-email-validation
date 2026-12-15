package laravelemail

import (
	"fmt"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-email-validation"
	"go.laravel.com/config"
)

// Config holds application-wide defaults for PHP Laravel's email rule.
// Start with [DefaultConfig] when constructing it outside [New].
type Config struct {
	// DefaultModes sets the strategies for rules without explicit modes.
	// An empty list selects the PHP Laravel default, rfc.
	DefaultModes []Mode

	// Resolver supplies DNS records for email:dns. Nil uses the network resolver.
	Resolver emailvalidation.DNSResolver

	// DNSTimeout bounds each lookup made by the built-in network resolver.
	DNSTimeout time.Duration

	// MaxDNSLookups bounds the number of candidate domains checked per address.
	MaxDNSLookups int

	// InvisibleCheck adds invisible and bidirectional formatting checks to email:spoof.
	InvisibleCheck bool

	// Message sets the email failure template, analogous to PHP's validation.email.
	// An empty template uses the framework's default message.
	Message string
}

// DefaultConfig returns the PHP Laravel email rule's RFC default and the core
// package's default DNS limits.
func DefaultConfig() Config {
	return Config{
		DefaultModes:  []Mode{ModeRFC},
		DNSTimeout:    emailvalidation.DefaultDNSTimeout,
		MaxDNSLookups: emailvalidation.DefaultMaxDNSLookups,
	}
}

// Validate checks the configured modes and DNS limits.
func (c Config) Validate() error {
	_, err := normalizeModes(c.DefaultModes)
	if err != nil {
		return err
	}
	if c.DNSTimeout <= 0 {
		return fmt.Errorf("%w: DNS timeout must be positive", emailvalidation.ErrInvalidConfig)
	}
	if c.MaxDNSLookups <= 0 {
		return fmt.Errorf("%w: maximum DNS lookups must be positive", emailvalidation.ErrInvalidConfig)
	}
	return nil
}

func (c *Config) readFrom(env *config.Env) {
	c.DefaultModes = env.Value("EMAIL_VALIDATION_MODES", c.DefaultModes, ParseModes)
	c.DNSTimeout = env.Value("EMAIL_VALIDATION_DNS_TIMEOUT", c.DNSTimeout, func(raw string) (time.Duration, error) {
		return time.ParseDuration(strings.TrimSpace(raw))
	})
	c.MaxDNSLookups = env.Int("EMAIL_VALIDATION_MAX_DNS_LOOKUPS", c.MaxDNSLookups)
	c.InvisibleCheck = env.Bool("EMAIL_VALIDATION_INVISIBLE_CHECK", c.InvisibleCheck)
}
