// Package emailvalidation validates RFC email addresses and message identifiers
// and provides DNS, Unicode spoof, and PHP filter strategies.
//
// Use NewRFCValidation to inspect syntax and warnings or NewNoRFCWarningsValidation
// to require warning-free syntax. NewMultipleValidationWithAnd combines checks.
// DNS lookups run only when the caller uses DNSCheckValidation.
//
// The RFC strategies follow egulias/email-validator version 4.0.5. Input sizes
// and comment depth are bounded, and malformed UTF-8 and unsafe line breaks
// fail validation.
package emailvalidation
