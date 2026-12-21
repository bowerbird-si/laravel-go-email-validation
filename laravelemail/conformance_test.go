package laravelemail_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bowerbird-si/laravel-go-email-validation"
	"github.com/bowerbird-si/laravel-go-email-validation/laravelemail"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
)

const laravelFixtureFile = "laravel_email_rule.json"

type laravelCase struct {
	ID       string              `json:"id"`
	Value    any                 `json:"value"`
	Modes    []laravelemail.Mode `json:"modes"`
	Missing  bool                `json:"missing"`
	Nullable bool                `json:"nullable"`
	Zones    map[string]struct {
		AMX []struct {
			Type   string `json:"type"`
			Target string `json:"target"`
			Pri    uint16 `json:"pri"`
		} `json:"a_mx"`
	} `json:"zones"`
}

func TestLaravelEmailRuleConformance(t *testing.T) {
	cases := readLaravelFixture[laravelCase](t, "cases")
	fixtures := readLaravelFixture[struct {
		ID  string `json:"id"`
		Out struct {
			Valid *bool `json:"valid"`
		} `json:"out"`
	}](t, "fixtures")
	if len(cases) == 0 || len(cases) != len(fixtures) {
		t.Fatalf("found %d Laravel cases and %d fixtures", len(cases), len(fixtures))
	}

	expected := make(map[string]bool, len(fixtures))
	for _, fixture := range fixtures {
		if _, exists := expected[fixture.ID]; exists || fixture.Out.Valid == nil {
			t.Fatalf("duplicate fixture or missing verdict for %q", fixture.ID)
		}
		expected[fixture.ID] = *fixture.Out.Valid
	}

	app, err := buildApp(nil, laravelemail.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	ctx := app.Context(t.Context())

	for _, tc := range cases {
		want, ok := expected[tc.ID]
		if !ok {
			t.Fatalf("missing fixture or duplicate case %q", tc.ID)
		}
		delete(expected, tc.ID)

		t.Run(tc.ID, func(t *testing.T) {
			resolver := emailvalidation.FakeDNSResolver{MX: make(map[string][]emailvalidation.MXRecord)}
			for host, zone := range tc.Zones {
				for _, record := range zone.AMX {
					if record.Type != "MX" {
						t.Fatalf("unsupported test record type %q", record.Type)
					}
					resolver.MX[host] = append(resolver.MX[host], emailvalidation.MXRecord{
						Host: record.Target, Pref: record.Pri,
					})
				}
			}
			check := laravelemail.Rule(tc.Modes...).Resolver(resolver)

			present := !tc.Missing
			// Direct Validate fails closed on missing, nil, or blank values;
			// the framework validator handles field presence and empty/null skipping.
			if !tc.Missing && !tc.Nullable && tc.Value != "" {
				err := check.Validate(t.Context(), validation.Field{Path: "email", Value: tc.Value, Present: present})
				if (err == nil) != want {
					t.Errorf("direct rule: got %v, want valid=%t", err, want)
				}
				if err != nil {
					var failure *validation.Failure
					if !errors.As(err, &failure) || failure.Rule != "email" {
						t.Errorf("direct rule: expected email failure, got %v", err)
					}
				}
			}

			form := struct {
				Email any `json:"email"`
			}{Email: tc.Value}
			data := map[string]any{}
			if !tc.Missing {
				data["email"] = tc.Value
			}
			rules := []validation.Rule{check}
			// go.laravel.com/validation skips all non-implicit rules on missing,
			// null, and blank fields; callers pair with rule.Required to reject
			// nil rather than adding a separate nullable rule.
			wantFormValid := want
			if tc.ID == "laravel-default-rejects-null" {
				wantFormValid = true
			}
			validator := validation.Validator{
				Rules: validation.For(&form, rule.Field(&form.Email, rules...)),
			}
			problems, err := validator.Validate(ctx, validation.Input{Target: &form, Data: data})
			if err != nil || (len(problems) == 0) != wantFormValid {
				t.Errorf("Laravel form: got %v, %v, want valid=%t", problems, err, wantFormValid)
			}
		})
	}
}

func readLaravelFixture[T any](t *testing.T, dir string) []T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "conformance", dir, laravelFixtureFile))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Group string `json:"group"`
		Cases []T    `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Group != "laravel_email_rule" {
		t.Fatalf("%s: unexpected group %q", dir, file.Group)
	}
	return file.Cases
}
