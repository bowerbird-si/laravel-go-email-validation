package emailvalidation

import (
	"strings"
	"testing"
)

func TestFilterValidation(t *testing.T) {
	for _, test := range []struct {
		address string
		ascii   bool
		unicode bool
	}{
		{"alias@example.com", true, true},
		{"!#$%&'*+-/=?^_`{|}~.alias@sub.example.net", true, true},
		{`""@example.com`, true, true},
		{`"a"."b"@example.com`, true, true},
		{`a."b".c@example.com`, true, true},
		{`"a".""@example.com`, true, true},
		{`"a""b"@example.com`, false, false},
		{`"a".@example.com`, false, false},
		{`"a"..b@example.com`, false, false},
		{`"a.b"."é".١@example.com`, false, true},
		{`"a@b,>"@example.com`, true, true},
		{`"a\ b"@example.com`, true, true},
		{`"a\"b"@example.com`, true, true},
		{`"a\\b"@example.com`, true, true},
		{"é@example.com", false, true},
		{`"é"@example.com`, false, true},
		{"alias@é.example.com", false, false},
		{"alias@xn--9ca.example.com", true, true},
		{"alias@[192.0.2.1]", true, true},
		{"alias@[IPv6:2001:db8::1]", true, true},
		{"alias@[ipv6:::ffff:192.0.2.1]", true, true},
		{"alias@[IPv6:fe80::1%test]", false, false},
		{"alias@[2001:db8::1]", false, false},
		{"alias@[192.000.2.1]", false, false},
		{"alias@[192.0.2.1]x", false, false},
		{"alias@[999.0.2.1]", false, false},
		{"alias@localhost", false, false},
		{"alias@example.7test", false, false},
		{"alias@example.c7", true, true},
		{"alias@example..com", false, false},
		{"alias@example.com.", false, false},
		{"alias@-sub.example.com", false, false},
		{"alias@sub-.example.com", false, false},
		{"alias@sub_.example.com", false, false},
		{"@example.com", false, false},
		{"alias@", false, false},
		{"alias@@example.com", false, false},
		{".alias@example.com", false, false},
		{"alias.@example.com", false, false},
		{"a..b@example.com", false, false},
		{"a(x)@example.com", false, false},
		{`"a b"@example.com`, false, false},
		{`"a\é"@example.com`, false, false},
		{"\"a\r\n b\"@example.com", false, false},
		{"a\x00@example.com", false, false},
		{"\xff@example.com", false, false},
		{strings.Repeat("a", 64) + "@example.com", true, true},
		{strings.Repeat("a", 65) + "@example.com", false, false},
		{strings.Repeat("é", 32) + "@example.com", false, true},
		{strings.Repeat("ü", 33) + "@example.com", false, true},
		{strings.Repeat("ü", 64) + "@example.com", false, true},
		{strings.Repeat("ü", 65) + "@example.com", false, false},
		{strings.Repeat("ü", 64) + "@" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + "com", false, false},
		{"a@" + strings.Repeat("a", 64) + ".example.com", false, false},
	} {
		ascii := NewFilterValidation().Validate(t.Context(), test.address)
		international := NewFilterUnicodeValidation().Validate(t.Context(), test.address)
		if ascii.IsValid() != test.ascii || international.IsValid() != test.unicode {
			t.Errorf("filter %q: ASCII %v, Unicode %v", test.address, ascii.Error(), international.Error())
		}
	}
}

func TestFilterEmailByteLimit(t *testing.T) {
	for _, length := range []int{254, 255, 258} {
		suffix := strings.Repeat(strings.Repeat("a", 60)+".", 2) + "example.com"
		domain := strings.Repeat("a", length-64-2-len(suffix)) + "." + suffix
		for _, local := range []string{strings.Repeat("a", 64), strings.Repeat("é", 32)} {
			address := local + "@" + domain
			if len(address) != length {
				t.Fatalf("test generated length %d, want %d", len(address), length)
			}
			if got := NewFilterUnicodeValidation().Validate(t.Context(), address); got.IsValid() != (length == 254) {
				t.Errorf("Unicode filter at %d bytes: %v", length, got.Error())
			}
			if got := NewFilterValidation().Validate(t.Context(), address); got.IsValid() != (length == 254 && local[0] == 'a') {
				t.Errorf("ASCII filter at %d bytes: %v", length, got.Error())
			}
		}
	}
}

func TestFilterRejectsNonLetterOrNumberUnicode(t *testing.T) {
	for _, char := range []string{"😀", "€", "\u0301", "\u202e", "\x00", "\r", "\n", "\t"} {
		for _, local := range []string{"a" + char, `"a` + char + `"`} {
			if result := NewFilterUnicodeValidation().Validate(t.Context(), local+"@example.com"); result.IsValid() {
				t.Errorf("Unicode filter accepted local part %q", local)
			}
		}
	}
}

func TestFilterIPv6SingleGroupCompressionAndUnicodeQuotedPairs(t *testing.T) {
	// Single-group :: compression (including IPv4-embedded suffix counting as two groups) is rejected.
	for _, addr := range []string{
		"user@[IPv6:2001:db8:1:2:3:4:5::]",
		"user@[IPv6:2001:db8:1:2:3::192.0.2.1]",
	} {
		if got := NewFilterValidation().Validate(t.Context(), addr); got.IsValid() {
			t.Fatalf("FilterValidation accepted single-group IPv6 :: compression %q", addr)
		}
		if got := NewFilterUnicodeValidation().Validate(t.Context(), addr); got.IsValid() {
			t.Fatalf("FilterUnicodeValidation accepted single-group IPv6 :: compression %q", addr)
		}
	}
	// Two-group :: compression remains valid.
	for _, addr := range []string{
		"user@[IPv6:2001:db8:1:2:3:4::]",
		"user@[IPv6:2001:db8:1:2::192.0.2.1]",
	} {
		if got := NewFilterValidation().Validate(t.Context(), addr); got.IsInvalid() {
			t.Fatalf("FilterValidation rejected two-group IPv6 :: compression %q: %v", addr, got.Error())
		}
	}
	// FILTER_FLAG_EMAIL_UNICODE accepts \K (U+212A) and \ſ (U+017F) quoted pairs, while ASCII filter rejects them.
	for _, addr := range []string{`"user\K"@example.com`, `"user\ſ"@example.com`} {
		if got := NewFilterUnicodeValidation().Validate(t.Context(), addr); got.IsInvalid() {
			t.Fatalf("FilterUnicodeValidation rejected %q: %v", addr, got.Error())
		}
		if got := NewFilterValidation().Validate(t.Context(), addr); got.IsValid() {
			t.Fatalf("FilterValidation accepted Unicode quoted pair %q", addr)
		}
	}
	// Domains stay strictly ASCII under FilterUnicodeValidation.
	for _, addr := range []string{"user@eKample.com", "user@example.Kom", "user@eſample.com"} {
		if got := NewFilterUnicodeValidation().Validate(t.Context(), addr); got.IsValid() {
			t.Fatalf("FilterUnicodeValidation accepted non-ASCII domain %q", addr)
		}
	}
}

func TestUpstreamStrictAndDNSComposition(t *testing.T) {
	strategy, err := NewMultipleValidationWithAnd([]Validation{
		NewNoRFCWarningsValidation(),
		NewDNSCheckValidation(FakeDNSResolver{}),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"alias@example.com", "alias(comment)@example.com", "foo..bar@example.com", "alias@localhost",
	} {
		if New().IsValid(input, strategy) {
			t.Errorf("strict and DNS accepted %q", input)
		}
	}
}
