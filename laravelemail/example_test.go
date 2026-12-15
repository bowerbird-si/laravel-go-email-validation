package laravelemail_test

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-email-validation/laravelemail"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

type signupForm struct {
	Email string `json:"email"`
}

// Rules defines the signup form's required email field.
func (f *signupForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Email, rule.Required, laravelemail.Rule().RFC().Spoof()))
}

func ExampleRule() {
	form := signupForm{Email: "alice@example.com"}
	failures, err := validation.Validate(context.Background(), &form)
	fmt.Println(err == nil && len(failures) == 0)

	form.Email = "invalid"
	failures, _ = validation.Validate(context.Background(), &form)
	fmt.Println(failures.Messages("email")[0])

	// Output:
	// true
	// The email field must be a valid email address.
}
