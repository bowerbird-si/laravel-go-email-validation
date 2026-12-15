package emailvalidation_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-email-validation"
)

func Example() {
	validator := emailvalidation.New()
	fmt.Println(validator.IsValid("alias@example.com", emailvalidation.NewRFCValidation()))
	// Output: true
}

func ExampleParseEmail() {
	result := emailvalidation.ParseEmail(`"alias@sample"@example.com`)
	fmt.Println(result.LocalPart(), result.DomainPart())
	fmt.Println(result.HasWarning(emailvalidation.WarningQuotedString))
	// Output:
	// "alias@sample" example.com
	// true
}

func ExampleNewDNSCheckValidation() {
	resolver := emailvalidation.FakeDNSResolver{
		MX: map[string][]emailvalidation.MXRecord{
			"example.com": {{Host: "mx.example.com", Pref: 10}},
		},
	}
	strategy := emailvalidation.NewDNSCheckValidation(resolver)
	fmt.Println(emailvalidation.New().IsValid("alias@example.com", strategy))
	// Output: true
}

func ExampleAreConfusable() {
	fmt.Println(emailvalidation.AreConfusable("sаmple@example.com", "sample@example.com"))
	// Output: true
}
