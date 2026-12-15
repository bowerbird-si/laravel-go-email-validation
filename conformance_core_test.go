package emailvalidation_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bowerbird-si/laravel-go-email-validation"
)

type conformanceCaseFile struct {
	Group string            `json:"group"`
	Cases []conformanceCase `json:"cases"`
}

type conformanceCase struct {
	ID          string                   `json:"id"`
	Fn          string                   `json:"fn"`
	Email       string                   `json:"email"`
	Mode        string                   `json:"mode"`
	Zones       map[string]fixtureZone   `json:"zones"`
	Validations []fixtureValidationEntry `json:"validations"`
}

type fixtureZone struct {
	AMX       []fixtureDNSRecord `json:"a_mx"`
	AAAA      []fixtureDNSRecord `json:"aaaa"`
	AMXError  bool               `json:"a_mx_error"`
	AAAAError bool               `json:"aaaa_error"`
}

type fixtureDNSRecord struct {
	Type   string `json:"type"`
	Target string `json:"target"`
	Pri    uint16 `json:"pri"`
	IP     string `json:"ip"`
	IPv6   string `json:"ipv6"`
	Host   string `json:"host"`
}

type fixtureValidationEntry struct {
	Kind  string                 `json:"kind"`
	Zones map[string]fixtureZone `json:"zones"`
}

type conformanceFixtureFile struct {
	Group string                   `json:"group"`
	Cases []conformanceFixtureCase `json:"cases"`
}

type conformanceFixtureCase struct {
	ID  string                `json:"id"`
	Out conformanceFixtureOut `json:"out"`
}

type conformanceFixtureOut struct {
	Valid       *bool            `json:"valid"`
	HasWarnings bool             `json:"has_warnings"`
	Warnings    []fixtureWarning `json:"warnings"`
	Error       *fixtureError    `json:"error"`
	LocalPart   *string          `json:"local_part"`
	DomainPart  *string          `json:"domain_part"`
	LeftPart    *string          `json:"left_part"`
	RightPart   *string          `json:"right_part"`
	Exception   string           `json:"exception"`
	Message     string           `json:"message"`
}

type fixtureWarning struct {
	Name      string `json:"name"`
	Code      int    `json:"code"`
	RFCNumber int    `json:"rfc_number"`
	Message   string `json:"message"`
}

type fixtureReason struct {
	Name        string `json:"name"`
	Code        int    `json:"code"`
	Description string `json:"description"`
}

type fixtureError struct {
	Kind        string          `json:"kind"`
	Reason      fixtureReason   `json:"reason"`
	Code        int             `json:"code"`
	Description string          `json:"description"`
	Reasons     []fixtureReason `json:"reasons"`
}

func loadConformanceGroup(t *testing.T, group string) ([]conformanceCase, map[string]conformanceFixtureOut) {
	t.Helper()
	casesRaw, err := os.ReadFile(filepath.Join("testdata", "conformance", "cases", group+".json"))
	if err != nil {
		t.Fatalf("read cases/%s.json: %v", group, err)
	}
	fixRaw, err := os.ReadFile(filepath.Join("testdata", "conformance", "fixtures", group+".json"))
	if err != nil {
		t.Fatalf("read fixtures/%s.json: %v", group, err)
	}

	var cf conformanceCaseFile
	if err := json.Unmarshal(casesRaw, &cf); err != nil {
		t.Fatalf("unmarshal cases/%s.json: %v", group, err)
	}
	var ff conformanceFixtureFile
	if err := json.Unmarshal(fixRaw, &ff); err != nil {
		t.Fatalf("unmarshal fixtures/%s.json: %v", group, err)
	}

	outs := make(map[string]conformanceFixtureOut, len(ff.Cases))
	for _, fc := range ff.Cases {
		outs[fc.ID] = fc.Out
	}
	if len(cf.Cases) != len(outs) {
		t.Fatalf("group %s: %d cases vs %d fixtures", group, len(cf.Cases), len(outs))
	}
	return cf.Cases, outs
}

func resolverFromZones(zones map[string]fixtureZone) emailvalidation.FakeDNSResolver {
	r := emailvalidation.FakeDNSResolver{
		MX:         make(map[string][]emailvalidation.MXRecord),
		A:          make(map[string][]string),
		AAAA:       make(map[string][]string),
		MXErrors:   make(map[string]error),
		AErrors:    make(map[string]error),
		AAAAErrors: make(map[string]error),
	}
	for host, z := range zones {
		if z.AMXError {
			r.MXErrors[host] = errors.New("simulated lookup error")
			r.AErrors[host] = errors.New("simulated lookup error")
		}
		for _, rec := range z.AMX {
			switch rec.Type {
			case "MX":
				r.MX[host] = append(r.MX[host], emailvalidation.MXRecord{Host: rec.Target, Pref: rec.Pri})
			case "A":
				r.A[host] = append(r.A[host], rec.IP)
			}
		}
		if z.AAAAError {
			r.AAAAErrors[host] = errors.New("simulated AAAA error")
		}
		for _, rec := range z.AAAA {
			if rec.Type == "AAAA" {
				r.AAAA[host] = append(r.AAAA[host], rec.IPv6)
			}
		}
	}
	return r
}

func warningCodes(ws []emailvalidation.Warning) []int {
	codes := make([]int, len(ws))
	for i, w := range ws {
		codes[i] = int(w.Code)
	}
	slices.Sort(codes)
	return codes
}

func fixtureWarningCodes(ws []fixtureWarning) []int {
	codes := make([]int, len(ws))
	for i, w := range ws {
		codes[i] = w.Code
	}
	slices.Sort(codes)
	return codes
}

func assertResultMatchesFixture(t *testing.T, id string, res emailvalidation.Result, exp conformanceFixtureOut, checkValidError bool) {
	t.Helper()
	if exp.Valid == nil {
		t.Fatalf("%s: expected non-nil valid flag", id)
	}
	if res.IsValid() != *exp.Valid {
		t.Errorf("%s: valid = %v, want %v (got err=%v, got warnings=%v, exp err=%+v, exp warnings=%+v)",
			id, res.IsValid(), *exp.Valid, res.Error(), res.Warnings(), exp.Error, exp.Warnings)
		return
	}
	if res.HasWarnings() != exp.HasWarnings {
		t.Errorf("%s: has_warnings = %v, want %v (got=%v, want=%v)",
			id, res.HasWarnings(), exp.HasWarnings, res.Warnings(), exp.Warnings)
	}
	gotCodes := warningCodes(res.Warnings())
	wantCodes := fixtureWarningCodes(exp.Warnings)
	if !slices.Equal(gotCodes, wantCodes) {
		t.Errorf("%s: warning codes = %v (%v), want %v (%+v)", id, gotCodes, res.Warnings(), wantCodes, exp.Warnings)
	}
	if checkValidError {
		if exp.Error == nil {
			if res.Error() != nil {
				t.Errorf("%s: unexpected error %v", id, res.Error())
			}
		} else {
			if res.Error() == nil {
				t.Errorf("%s: error = nil, want %+v", id, exp.Error)
				return
			}
			gotErr := res.Error()
			if gotErr.Error() != exp.Error.Description {
				t.Errorf("%s: error description = %q, want %q", id, gotErr.Error(), exp.Error.Description)
			}
			if exp.Error.Kind == "MultipleErrors" {
				if !gotErr.IsMultiple {
					t.Errorf("%s: IsMultiple = false, want true", id)
				}
				if int(gotErr.Code()) != exp.Error.Code {
					t.Errorf("%s: error code = %d, want %d", id, gotErr.Code(), exp.Error.Code)
				}
				var gotKinds, wantKinds []string
				for _, r := range gotErr.Reasons {
					gotKinds = append(gotKinds, string(r.Kind))
				}
				for _, r := range exp.Error.Reasons {
					wantKinds = append(wantKinds, r.Name)
				}
				if !slices.Equal(gotKinds, wantKinds) {
					t.Errorf("%s: multiple reasons = %v, want %v", id, gotKinds, wantKinds)
				}
			} else {
				if string(gotErr.Reason.Kind) != exp.Error.Reason.Name {
					t.Errorf("%s: reason kind = %q (code %d), want %q (code %d)",
						id, gotErr.Reason.Kind, gotErr.Reason.Code, exp.Error.Reason.Name, exp.Error.Reason.Code)
				}
				if int(gotErr.Code()) != exp.Error.Code {
					t.Errorf("%s: error code = %d, want %d", id, gotErr.Code(), exp.Error.Code)
				}
			}
		}
	}
}

func TestCoreConformanceRFC(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "rfc")
	v := emailvalidation.New()
	rfc := emailvalidation.NewRFCValidation()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			exp := outs[tc.ID]
			res := v.Validate(tc.Email, rfc)
			switch tc.ID {
			case "rfc-invalid-quoted-trailing-backslash":
				// RFC 5322 permits an escaped backslash followed by a closing quote.
				if res.IsInvalid() || res.LocalPart() != `"user\\"` || res.DomainPart() != "example.com" ||
					!res.HasWarning(emailvalidation.WarningQuotedString) {
					t.Fatalf("escaped backslash: got %v, parts %q and %q, warnings %v",
						res.Error(), res.LocalPart(), res.DomainPart(), res.Warnings())
				}
				return
			case "rfc-invalid-second-label-63-quirk":
				// RFC 1035's 63-byte limit applies to the label without its separator.
				if res.IsInvalid() || res.LocalPart() != "alice" || res.DomainPart() != tc.Email[len("alice@"):] || res.HasWarnings() {
					t.Fatalf("63-byte label: got %v, parts %q and %q, warnings %v",
						res.Error(), res.LocalPart(), res.DomainPart(), res.Warnings())
				}
				return
			}
			assertResultMatchesFixture(t, tc.ID, res, exp, true)
			if exp.LocalPart != nil && res.IsValid() && res.LocalPart() != *exp.LocalPart {
				t.Errorf("%s: local_part = %q, want %q", tc.ID, res.LocalPart(), *exp.LocalPart)
			}
			if exp.DomainPart != nil && res.IsValid() && res.DomainPart() != *exp.DomainPart {
				t.Errorf("%s: domain_part = %q, want %q", tc.ID, res.DomainPart(), *exp.DomainPart)
			}
		})
	}
}

func TestCoreConformanceStrict(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "strict")
	v := emailvalidation.New()
	strict := emailvalidation.NewNoRFCWarningsValidation()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			res := v.Validate(tc.Email, strict)
			assertResultMatchesFixture(t, tc.ID, res, outs[tc.ID], true)
		})
	}
}

func TestCoreConformanceMessageID(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "message_id")
	v := emailvalidation.New()
	msgID := emailvalidation.NewMessageIDValidation()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			exp := outs[tc.ID]
			res := v.Validate(tc.Email, msgID)
			assertResultMatchesFixture(t, tc.ID, res, exp, true)
			if exp.LeftPart != nil && res.IsValid() && res.LocalPart() != *exp.LeftPart {
				t.Errorf("%s: left_part = %q, want %q", tc.ID, res.LocalPart(), *exp.LeftPart)
			}
			if exp.RightPart != nil && res.IsValid() && res.DomainPart() != *exp.RightPart {
				t.Errorf("%s: right_part = %q, want %q", tc.ID, res.DomainPart(), *exp.RightPart)
			}
		})
	}
}

func TestCoreConformanceSpoof(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "spoof")
	v := emailvalidation.New()
	spoof := emailvalidation.NewSpoofCheckValidation()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			res := v.Validate(tc.Email, spoof)
			assertResultMatchesFixture(t, tc.ID, res, outs[tc.ID], true)
		})
	}
}

func TestCoreConformanceDNS(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "dns")
	v := emailvalidation.New()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			exp := outs[tc.ID]
			dns := emailvalidation.NewDNSCheckValidation(resolverFromZones(tc.Zones))
			res := v.ValidateContext(context.Background(), tc.Email, dns)
			if tc.ID == "dns-valid-parent-domain-walk" {
				// RFC 5321 and RFC 7505 use the recipient's exact hostname.
				if err := res.Error(); err == nil || err.Reason.Kind != emailvalidation.ReasonKindNoDNSRecord {
					t.Fatalf("exact host: got %v, want NoDNSRecord", err)
				}
				fallback := emailvalidation.NewDNSCheckValidation(resolverFromZones(tc.Zones), emailvalidation.WithParentDomainFallback(true))
				assertResultMatchesFixture(t, tc.ID, v.Validate(tc.Email, fallback), exp, true)
				return
			}
			if tc.ID == "dns-invalid-missing-type-key" {
				// The typed resolver cannot represent a PHP array missing a
				// record type. It still produces the same NoDNSRecord error.
				exp.HasWarnings = false
				exp.Warnings = nil
			}
			// PHP can retain the earlier NoDNSRecord diagnostic on a valid
			// subdomain or IDN result. A successful Go result has no error.
			checkErr := exp.Valid == nil || !*exp.Valid
			assertResultMatchesFixture(t, tc.ID, res, exp, checkErr)
		})
	}
}

func TestCoreConformanceMultiple(t *testing.T) {
	cases, outs := loadConformanceGroup(t, "multiple")
	v := emailvalidation.New()

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			exp := outs[tc.ID]
			var list []emailvalidation.Validation
			for _, entry := range tc.Validations {
				switch entry.Kind {
				case "rfc":
					list = append(list, emailvalidation.NewRFCValidation())
				case "no_rfc_warnings":
					list = append(list, emailvalidation.NewNoRFCWarningsValidation())
				case "spoof":
					list = append(list, emailvalidation.NewSpoofCheckValidation())
				case "dns":
					list = append(list, emailvalidation.NewDNSCheckValidation(resolverFromZones(entry.Zones)))
				default:
					t.Fatalf("unknown validation kind %q", entry.Kind)
				}
			}
			mode := emailvalidation.AllowAllErrors
			if tc.Mode == "stop_on_error" {
				mode = emailvalidation.StopOnError
			}
			multi, err := emailvalidation.NewMultipleValidationWithAnd(list, mode)
			if exp.Exception == "EmptyValidationList" {
				if !errors.Is(err, emailvalidation.ErrEmptyValidationList) {
					t.Fatalf("%s: err = %v, want ErrEmptyValidationList", tc.ID, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected constructor err: %v", tc.ID, err)
			}
			res := v.ValidateContext(context.Background(), tc.Email, multi)
			assertResultMatchesFixture(t, tc.ID, res, exp, true)
		})
	}
}
