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
		{strings.Repeat("a", 64) + "@" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 49) + ".example.com", true, true},
		{strings.Repeat("a", 64) + "@" + strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 50) + ".example.com", false, false},
	} {
		ascii := NewFilterValidation().Validate(t.Context(), test.address)
		international := NewFilterUnicodeValidation().Validate(t.Context(), test.address)
		if ascii.IsValid() != test.ascii || international.IsValid() != test.unicode {
			t.Errorf("filter %q: ASCII %v, Unicode %v", test.address, ascii.Error(), international.Error())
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
