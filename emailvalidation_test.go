package emailvalidation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestLexerTokenKinds(t *testing.T) {
	symbols := "\r\t\n @:.\"`'-\\/()<>[];,{}|~=+?#_* !&^$%\x00"
	for _, symbol := range symbols {
		got := lex(string(symbol))[0]
		if got.kind != tokenKind(symbol) {
			t.Errorf("lex(%q) = %d, want %d", symbol, got.kind, symbol)
		}
	}
	for value, want := range map[string]tokenKind{
		"": tokenEnd, "foo": tokenGeneric, "á": tokenGeneric, "Ç": tokenGeneric,
		"\r\n": TokenCRLF, "IPv6": TokenIPv6Tag, "::": TokenDoubleColon,
		"¿": tokenInvertedQuestion, "¡": tokenInvertedExclamation,
		"\xe2": TokenInvalid, "║": TokenInvalid, "€": TokenInvalid,
		"£": TokenInvalid, "¨": TokenInvalid,
	} {
		if got := lex(value)[0].kind; got != want {
			t.Errorf("lex(%q) = %d, want %d", value, got, want)
		}
	}
	for char := rune(1); char <= 0x9f; char++ {
		switch {
		case char == '\t', char == '\n', char == '\r', char >= 0x20 && char < 0x7f:
			continue
		}
		if got := lex(string(char))[0].kind; got != TokenInvalid {
			t.Errorf("control %U has token %d", char, got)
		}
	}
	input := "a46á123\r\n::\t  b"
	var values []string
	for _, tok := range lex(input) {
		values = append(values, tok.value)
		if !strings.HasPrefix(input[tok.start:], tok.value) {
			t.Fatalf("bad token byte offset: %#v", tok)
		}
	}
	want := []string{"a4", "6", "á", "123", "\r\n", "::", "\t", " ", " ", "b", ""}
	if !slices.Equal(values, want) {
		t.Errorf("token priority = %q, want %q", values, want)
	}
}

func TestParsedParts(t *testing.T) {
	for _, test := range []struct{ input, local, domain string }{
		{"test@example.com", "test", "example.com"},
		{`"user@name"@example.com`, `"user@name"`, "example.com"},
		{"validipv6@[IPv6:2001:db8:1ff::a0b:dbd0]", "validipv6", "[IPv6:2001:db8:1ff::a0b:dbd0]"},
		{"validipv4@[127.0.0.0]", "validipv4", "[127.0.0.0]"},
		{"some-local-part@some-random-but-large-domain-part.example.com", "some-local-part", "some-random-but-large-domain-part.example.com"},
		{"another-local-part@another.example.com", "another-local-part", "another.example.com"},
	} {
		got := ParseEmail(test.input)
		if got.IsInvalid() || got.LocalPart() != test.local || got.DomainPart() != test.domain {
			t.Errorf("ParseEmail(%q) = %q / %q, error %v", test.input, got.LocalPart(), got.DomainPart(), got.Error())
		}
	}
	id := New().Validate("a.b+&%$.c@localhost", NewMessageIDValidation())
	if id.IsInvalid() || id.LocalPart() != "a.b+&%$.c" || id.DomainPart() != "localhost" {
		t.Fatalf("message ID parts: %+v", id)
	}
}

func TestParserBounds(t *testing.T) {
	oversized := strings.Repeat("x", DefaultMaxInputBytes) + "@example.com"
	for _, result := range []Result{
		ParseEmail(oversized),
		ParseMessageID(oversized),
		New().Validate(oversized, NewRFCValidation(WithMaxInputBytes(len(oversized)))),
		ParseEmail("a@example.com", WithMaxInputBytes(1)),
	} {
		if err := result.Error(); err == nil || err.Reason.Kind != ReasonKindInputTooLong || !errors.Is(err, ErrInputTooLong) {
			t.Errorf("oversized input error: %v", err)
		}
	}
	if got := ParseEmail(oversized, WithMaxInputBytes(len(oversized))); got.IsInvalid() || !got.HasWarning(WarningLocalTooLong) || !got.HasWarning(WarningEmailTooLong) {
		t.Errorf("overridden limit: %v, warnings %v", got.Error(), got.Warnings())
	}

	for _, depth := range []int{1, DefaultMaxCommentDepth, DefaultMaxCommentDepth + 1, 1500} {
		comment := strings.Repeat("(", depth) + "x" + strings.Repeat(")", depth)
		for _, email := range []string{"a" + comment + "@example.com", "a@invalid" + comment + ".example.com"} {
			got := ParseEmail(email)
			if depth > DefaultMaxCommentDepth {
				if err := got.Error(); err == nil || err.Reason.Kind != ReasonKindCommentDepthExceeded || !errors.Is(err, ErrCommentDepthExceeded) {
					t.Errorf("depth %d: %v", depth, err)
				}
			} else if got.IsInvalid() || !got.HasWarning(WarningComment) {
				t.Errorf("depth %d: %v, warnings %v", depth, got.Error(), got.Warnings())
			}
		}
	}
	if err := ParseEmail("a((x))@example.com", WithMaxCommentDepth(1)).Error(); !errors.Is(err, ErrCommentDepthExceeded) {
		t.Fatalf("custom comment limit: %v", err)
	}
	if err := ParseEmail("a@example.com", WithMaxCommentDepth(0)).Error(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid comment limit: %v", err)
	}
}

func TestParserRejectsUnsafeInput(t *testing.T) {
	for _, test := range []struct {
		input string
		kind  ReasonKind
	}{
		{"a@[127.0.0.1]x", ReasonKindExpectingATEXT},
		{"a@[IPv6:::1]\r\n trailing", ReasonKindExpectingATEXT},
		{"a@[missing@example.com", ReasonKindExpectingDomainLiteralClose},
		{"a@example.com\r\n", ReasonKindCRLFX2},
		{"a@example.com ", ReasonKindExpectingATEXT},
		{"a\r\n\r\n @example.com", ReasonKindCRLFX2},
		{"a\r@example.com", ReasonKindCRNoLF},
		{"a\n@example.com", ReasonKindExpectingCTEXT},
		{"\"a\r\"@example.com", ReasonKindExpectingATEXT},
		{"\"a\t\"@example.com", ReasonKindExpectingATEXT},
		{"\"a\n\"@example.com", ReasonKindExpectingATEXT},
		{"a@[example\x00]", ReasonKindExpectingDTEXT},
		{"a\x00@example.com", ReasonKindExpectingATEXT},
		{"a@ex\xffample.com", ReasonKindExpectingATEXT},
		{"\x80\x81\x82@\x83\x84\x85.\x86\x87\x88", ReasonKindExpectingATEXT},
		{"a@xn--.test", ReasonKindDomainHyphened},
		{"a@xn--a.test", ReasonKindExpectingATEXT},
	} {
		err := ParseEmail(test.input).Error()
		if err == nil || err.Reason.Kind != test.kind {
			t.Errorf("ParseEmail(%q) = %v, want %s", test.input, err, test.kind)
		}
	}
	for _, input := range []string{
		"a\r\n @example.com",
		"\"a\r\n b\"@example.com",
		"a@[\n]",
	} {
		if result := ParseEmail(input); result.IsInvalid() || !result.HasWarnings() {
			t.Errorf("ParseEmail(%q) = %v, warnings %v; want valid with warnings", input, result.Error(), result.Warnings())
		}
	}
	for _, input := range []string{
		"a\r\n @example.com", "\"a\r\n b\"@example.com", "a@[\n]",
		"a\\\r@example.com", "a\\\n@example.com", "a\\\r\n@example.com",
		"a(\x00)@example.com", "a@ex\x00ample.com", "a@[\x00]",
	} {
		for _, strategy := range []Validation{NewNoRFCWarningsValidation(), NewMessageIDValidation()} {
			if result := strategy.Validate(t.Context(), input); result.IsValid() {
				t.Errorf("%T accepted %q", strategy, input)
			}
		}
	}
	for _, input := range []string{
		"a\\\r@example.com", "a\\\n@example.com", "a\\\r\n@example.com",
		"a(\x00)@example.com", "a(\r)@example.com", "a(\n)@example.com", "a(\r\n)@example.com",
		"\"\t\"@example.com", "\"\r\"@example.com", "\"\x00\"@example.com", "\"a\r\nb\"@example.com",
		`"user\\\"@example.com`,
	} {
		if result := ParseEmail(input); result.IsValid() {
			t.Errorf("ParseEmail accepted %q", input)
		}
	}
	if err := ParseEmail("a())(()@example.com", WithMaxCommentDepth(1)).Error(); err == nil ||
		err.Reason.Kind != ReasonKindUnOpenedComment || err.Token != ")" {
		t.Errorf("extra closing parenthesis: %v", err)
	}
	if err := ParseMessageID("a@[\x00]").Error(); err == nil || err.Code() != 129 || err.Token != "\x00" {
		t.Errorf("message ID literal NUL: %v", err)
	}
}

func TestDomainLengthBoundaries(t *testing.T) {
	if got := ParseEmail("a@ok。" + strings.Repeat("a", 63) + "．example｡com"); got.IsInvalid() {
		t.Errorf("63-byte label with Unicode dots: %v", got.Error())
	}
	for _, domain := range []string{
		"ok.xn--a.com", "ok。xn--a.com", "ok.é_.com", strings.Repeat("ü", 129) + ".example.com",
	} {
		if result := ParseEmail("a@" + domain); result.IsValid() {
			t.Errorf("ParseEmail accepted invalid IDNA domain %q", domain)
		}
	}
	first := strings.Repeat("a", 63)
	rest := strings.Repeat("b", 62)
	domain := strings.Join([]string{first, rest, rest, strings.Repeat("x", 52), "example.com"}, ".")
	if len(domain) != 254 {
		t.Fatalf("fixture length = %d", len(domain))
	}
	if err := ParseEmail("a@" + domain).Error(); err == nil || err.Reason.Kind != ReasonKindDomainTooLong {
		t.Errorf("254-byte domain: %v", err)
	}
	domain = domain[1:]
	if got := ParseEmail("a@" + domain); got.IsInvalid() || !got.HasWarning(WarningEmailTooLong) {
		t.Errorf("253-byte domain: %v, warnings %v", got.Error(), got.Warnings())
	}
	if got := ParseEmail("a@" + strings.Repeat("ъ", 57) + ".test"); got.IsInvalid() {
		t.Errorf("63-byte Punycode label: %v", got.Error())
	}
	if err := ParseEmail("a@" + strings.Repeat("ъ", 58) + ".test").Error(); err == nil || err.Reason.Kind != ReasonKindLabelTooLong {
		t.Errorf("64-byte Punycode label: %v", err)
	}
}

func TestResultAndMultipleValidation(t *testing.T) {
	warning := warningDefinitions[WarningAddressLiteral]
	wantFirst := invalidEmail(ReasonKindExpectingATEXT, "T", "invalid syntax")
	wantSecond := invalidEmail(ReasonKindExpectingDomainLiteralClose, "[", "")
	if wantFirst.Code() != wantSecond.Code() || wantFirst.Reason.Kind == wantSecond.Reason.Kind {
		t.Fatal("reason kinds that share code 137 must be distinct")
	}
	if got := wantFirst.Error(); got != wantFirst.Reason.Description+" in char T" {
		t.Errorf("single error description = %q", got)
	}
	if got := warning.String(); got != "Address literal in domain part rfc: 5321internal code: 12" {
		t.Errorf("warning String() = %q", got)
	}
	if _, err := NewMultipleValidationWithAnd(nil); !errors.Is(err, ErrEmptyValidationList) {
		t.Fatalf("empty conjunction: %v", err)
	}
	if _, err := NewMultipleValidationWithAnd([]Validation{nil}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil strategy: %v", err)
	}

	calls := 0
	accept := validationFunc(func(_ context.Context, address string) Result {
		calls++
		if address != "alias@example.com" {
			t.Errorf("strategy received %q", address)
		}
		return NewResult(nil, warning, warning)
	})
	rejectFirst := validationFunc(func(context.Context, string) Result {
		calls++
		return NewResult(wantFirst, warningDefinitions[WarningTLD])
	})
	rejectSecond := validationFunc(func(context.Context, string) Result {
		calls++
		return NewResult(wantSecond)
	})
	validator := New()
	if !validator.IsValid("alias@example.com", accept) || calls != 1 {
		t.Fatalf("validator delegation called strategy %d times", calls)
	}
	for _, mode := range []MultipleMode{AllowAllErrors, StopOnError} {
		calls = 0
		strategies := []Validation{accept, rejectFirst, rejectFirst, rejectSecond}
		combined, err := NewMultipleValidationWithAnd(strategies, mode)
		if err != nil {
			t.Fatal(err)
		}
		strategies[0] = nil
		result := validator.Validate("alias@example.com", combined)
		got := result.Error()
		wantReasons := []Reason{wantFirst.Reason}
		wantCalls := 2
		if mode == AllowAllErrors {
			wantReasons = append(wantReasons, wantSecond.Reason)
			wantCalls = 4
		}
		if got == nil || !got.IsMultiple || got.Code() != 0 || !slices.Equal(got.Reasons, wantReasons) || got.Reason != wantFirst.Reason || calls != wantCalls {
			t.Fatalf("mode %d: %v, calls %d", mode, got, calls)
		}
		var expected strings.Builder
		for _, reason := range wantReasons {
			expected.WriteString(reason.Description + "\n")
		}
		if got.Description() != expected.String() {
			t.Errorf("multiple description = %q", got.Description())
		}
		if codes := warningCodes(result); !slices.Equal(codes, []WarningCode{WarningAddressLiteral, WarningTLD}) {
			t.Fatalf("warnings = %v", codes)
		}
		got.Reasons[0].Description = "changed"
		result.Warnings()[0].Message = "changed"
		if result.Error().Reasons[0] != wantFirst.Reason || result.Warnings()[0] != warning {
			t.Fatal("mutation escaped result copy")
		}
	}
	noWarnings := NewNoRFCWarningsValidation()
	if err := validator.Validate("non-email-string", noWarnings).Error(); err == nil || err.Reason.Kind != ReasonKindNoDomainPart {
		t.Errorf("strict syntax: %v", err)
	}
	if err := validator.Validate("test()@example.com", noWarnings).Error(); err == nil || err.Reason.Kind != ReasonKindRFCWarnings {
		t.Errorf("strict warnings: %v", err)
	}
	if !validator.IsValid("example@example.com", noWarnings) {
		t.Error("strict strategy retained past errors")
	}
}

func TestConcurrentValidator(t *testing.T) {
	validator := New()
	combined, err := NewMultipleValidationWithAnd([]Validation{
		NewRFCValidation(),
		NewDNSCheckValidation(FakeDNSResolver{MX: map[string][]MXRecord{"example.com": {{Host: "mx.example.com"}}}}),
		NewSpoofCheckValidation(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var tasks sync.WaitGroup
	for range 24 {
		tasks.Go(func() {
			ctx := context.Background()
			for range 16 {
				if !validator.IsValidContext(ctx, "alias@example.com", combined) {
					t.Error("valid input rejected")
				}
				if validator.IsValidContext(ctx, "bad..alias@example.com", combined) {
					t.Error("invalid input accepted")
				}
			}
		})
	}
	tasks.Wait()
}

type validationFunc func(context.Context, string) Result

func (fn validationFunc) Validate(ctx context.Context, email string) Result { return fn(ctx, email) }

func TestMultipleDefaultModeAndCauses(t *testing.T) {
	combined, err := NewMultipleValidationWithAnd([]Validation{
		NewRFCValidation(WithMaxInputBytes(1)),
		NewNoRFCWarningsValidation(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := combined.Validate(t.Context(), "a(note)@example.com")
	failure := result.Error()
	if failure == nil || !failure.IsMultiple || !errors.Is(failure, ErrInputTooLong) ||
		len(failure.Reasons) != 2 || failure.Reasons[1].Kind != ReasonKindRFCWarnings ||
		!result.HasWarning(WarningComment) {
		t.Fatalf("default mode result: %v, warnings %v", failure, result.Warnings())
	}

	pass, err := NewMultipleValidationWithAnd([]Validation{NewRFCValidation(), NewFilterValidation()})
	if err != nil || pass.Validate(t.Context(), "a@example.com").Error() != nil {
		t.Fatalf("successful conjunction: %v", err)
	}
}
