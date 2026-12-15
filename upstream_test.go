package emailvalidation

import (
	"slices"
	"strings"
	"testing"
)

// These cases are adapted from the egulias/email-validator 4.0.5 MIT test suite.
// Address fixtures use reserved names and the unsafe line-break cases assert
// the hardened Go behavior.

func TestUpstreamLocalValidEmails(t *testing.T) {
	inputs := []string{
		"â@example.test",
		"sample@example.com",
		"example@example.com",
		"sample_alias@example.net",
		"sam'ple@example.com",
		"sam\\ ple@example.com",
		"example((example))@example.net",
		"sample+a@example.com",
		"exampl=e@example.com",
		"инфо@почта.test",
		"\"username\"@example.com",
		"\"user,name\"@example.com",
		"\"user name\"@example.com",
		"\"user@name\"@example.com",
		"\"user\\\"name\"@example.com",
		"\"\\a\"@example.test",
		"\"test\\ test\"@example.test",
		"\"\"@example.test",
		"\"\\\"\"@example.test",
		"tést@töst.test",
		"1500111@пример-почты.test",
		"example@" + strings.Repeat("ъ", 40) + ".test",
	}

	for _, input := range inputs {
		result := ParseEmail(input)
		if result.IsInvalid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamLocalInvalidEmails(t *testing.T) {
	inputs := []string{
		"user  name@example.com",
		"user   name@example.com",
		"example.@example.com",
		"example@example@example.com",
		"(test_exampel@example.net",
		"example(example]example@example.com",
		".example@localhost",
		"ex\\ample@localhost",
		"user name@example.com",
		"usern,ame@example.com",
		"user[na]me@example.com",
		"\"\"\"@example.test",
		"\"\\\"@example.test",
		"\"test\"test@example.test",
		"\"test\"\"test\"@example.test",
		"\"test\".\"test\"@example.test",
		"\"test\".test@example.test",
		"\"test\"\u0000@example.test",
		"\"test\\\"@example.test",
		"\xe2@example.test",
		"\\r\\ntest@example.test",
		"\\r\\n test@example.test",
		"\\r\\n \\r\\ntest@example.test",
		"\\r\\n \\r\\ntest@example.test",
		"\\r\\n \\r\\n test@example.test",
		"test;123@example.net",
		"examp║le@example.com",
		"example@invalid-.domain.test",
		"example@-invalid.test",
		"0",
		"0",
	}

	for _, input := range inputs {
		result := ParseEmail(input)
		if result.IsValid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamLocalValidEmailsWithWarnings(t *testing.T) {
	tests := []struct {
		input    string
		warnings []WarningCode
	}{
		{"a5aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@example.com", []WarningCode{WarningLocalTooLong}},
		{"example@example", []WarningCode{WarningTLD}},
		{"example @invalid.example.com", []WarningCode{WarningCFWSNearAt}},
		{"example(examplecomment)@invalid.example.com", []WarningCode{WarningComment, WarningCFWSNearAt}},
		{"\"example\"@invalid.example.com", []WarningCode{WarningQuotedString}},
		{"too_long_localpart_too_long_localpart_too_long_localpart_too_long_localpart@invalid.example.com", []WarningCode{WarningLocalTooLong}},
	}

	for _, test := range tests {
		result := ParseEmail(test.input)
		if result.IsInvalid() {
			t.Errorf("ParseEmail(%q) failed: %v", test.input, result.Error())
			continue
		}
		got := warningCodes(result)
		if !slices.Equal(got, test.warnings) {
			t.Errorf("ParseEmail(%q) warnings = %v, want %v", test.input, got, test.warnings)
		}
	}
}

func TestUpstreamLocalInvalidEmailsWithErrors(t *testing.T) {
	tests := []struct {
		input       string
		kind        ReasonKind
		code        ReasonCode
		description string
		token       string
	}{
		{"@example.com", ReasonKindNoLocalPart, 130, "No local part", "@"},
		{"example..example@example.com", ReasonKindConsecutiveDot, 132, "Concecutive DOT found", "."},
		{"<example_example>@example.net", ReasonKindExpectingATEXT, 137, "Expecting ATEXT (Printable US-ASCII). Extended: Invalid token found", "<"},
		{".example@localhost", ReasonKindDotAtStart, 141, "Starts with a DOT", "."},
		{"example.@example.com", ReasonKindDotAtEnd, 142, "Dot at the end", "."},
		{"(example@localhost", ReasonKindUnclosedComment, 146, "No closing comment token found", "("},
		{"\"example@localhost", ReasonKindUnclosedQuotedString, 145, "Unclosed quoted string", "\""},
		{"exa\"mple@localhost", ReasonKindExpectingATEXT, 137, "Expecting ATEXT (Printable US-ASCII). Extended: https://tools.ietf.org/html/rfc5322#section-3.2.4 - quoted string should be a unit", "\""},
		{"comment)example@localhost", ReasonKindUnOpenedComment, 152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2", ")"},
		{"example(comment))@localhost", ReasonKindUnOpenedComment, 152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2", ")"},
		{"exampl\ne@example.com", ReasonKindAtextAfterCFWS, 133, "ATEXT found after CFWS", "\n"},
		{"exampl\te@example.com", ReasonKindAtextAfterCFWS, 133, "ATEXT found after CFWS", "\t"},
		{"exam\rple@example.com", ReasonKindCRNoLF, 150, "Missing LF after CR", "\r"},
	}

	for _, test := range tests {
		err := ParseEmail(test.input).Error()
		if err == nil || err.Reason.Kind != test.kind || err.Code() != test.code ||
			err.Reason.Description != test.description || err.Token != test.token {
			t.Errorf("ParseEmail(%q) = %#v, want %s (%d) at %q", test.input, err, test.kind, test.code, test.token)
		}
	}
}

func TestUpstreamDomainValidEmails(t *testing.T) {
	inputs := []string{
		"sample@example.com",
		"example@example.com",
		"example@localhost",
		"example@faked(fake).test",
		"инфо@почта.test",
		"tést@töst.test",
		"1500111@пример-почты.test",
		"validipv6@[IPv6:2001:db8:1ff::a0b:dbd0]",
		"validipv4@[127.0.0.0]",
		"validipv4@127.0.0.0",
		"withhyphen@domain-exam.test",
		"valid_long_domain@71846jnrsoj91yfhc18rkbrf90ue3onl8y46js38kae8inz0t1.5a-xdycuau.na49.le.example.com",
	}

	for _, input := range inputs {
		result := ParseEmail(input)
		if result.IsInvalid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamDomainInvalidEmails(t *testing.T) {
	inputs := []string{
		"test@example.com test",
		"example@example@example.com",
		"test_exampel@example.net]",
		"example@local\\host",
		"example@localhost\\",
		"example@localhost.",
		"example@[127.0.0.1]X",
		"example@[127.0.0.1]\r\n",
		"user@[127.0.0.1]>\r\ntrailing text",
		"username@ example . com",
		"username@ example.com",
		"example@(fake].test",
		"example@(fake.test",
		"username@example,com",
		"test@\xe2.test",
		"test@example.test \\r\\n",
		"test@example.test \\r\\n ",
		"test@example.test \\r\\n \\r\\n",
		"test@example.test \\r\\n\\r\\n",
		"test@example.test  \\r\\n\\r\\n ",
		"test@exam/ple.test",
		"test@foo;bar.test",
		"test@example..test",
		"test@examp'le.test",
		"email.email@email.\"",
		"test@email>",
		"test@email<",
		"test@email{",
		"username@examp,le.test",
		"test@ ",
		"invalidipv4@[127.\\0.0.0]",
		"test@example.com []",
		"test@example.com. []",
		"test@test. example.com",
		"example@toolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalparttoolonglocalpar",
		"example@toolonglocalparttoolonglocalparttoolonglocalparttoolonglocalpart.test",
		"example@toolonglocalparttoolonglocalparttoolonglocalparttoolonglocalpart.test.test",
		"example@test.toolonglocalparttoolonglocalparttoolonglocalparttoolonglocalpart.test",
		"test@email*a.test",
		"test@email!a.test",
		"test@email&a.test",
		"test@email^a.test",
		"test@email%a.test",
		"test@email$a.test",
		"test@email`a.test",
		"test@email|a.test",
		"test@email~a.test",
		"test@email{a.test",
		"test@email}a.test",
		"test@email=a.test",
		"test@email+a.test",
		"test@email_a.test",
		"test@email¡a.test",
		"test@email?a.test",
		"test@email#a.test",
		"test@email¨a.test",
		"test@email€a.test",
		"test@email$a.test",
		"test@email£a.test",
	}

	for _, input := range inputs {
		result := ParseEmail(input)
		if result.IsValid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamDomainValidEmailsWithWarnings(t *testing.T) {
	tests := []struct {
		input    string
		warnings []WarningCode
	}{
		{"example@invalid.example(examplecomment).test", []WarningCode{WarningComment}},
		{"example@[127.0.0.1]", []WarningCode{WarningAddressLiteral, WarningTLD}},
		{"example@[IPv6:2001:0db8:85a3:0000:0000:8a2e:0370:7334]", []WarningCode{WarningAddressLiteral, WarningTLD}},
		{"example@[IPv6:2001:0db8:85a3:0000:0000:8a2e:0370::]", []WarningCode{WarningAddressLiteral, WarningIPV6Deprecated, WarningTLD}},
		{"example@[IPv6:2001:0db8:85a3:0000:0000:8a2e:0370:7334::]", []WarningCode{WarningAddressLiteral, WarningIPV6MaxGroups, WarningTLD}},
		{"example@[IPv6:1::1::1]", []WarningCode{WarningAddressLiteral, WarningIPV6DoubleColon, WarningTLD}},
		{"example@[::1]", []WarningCode{WarningDomainLiteral, WarningTLD}},
		{"example@[::192.0.2.178]", []WarningCode{WarningDomainLiteral, WarningTLD}},
		{"example@[IPv6::2001:0db8:85a3:0000:0000:8a2e:0370:7334]", []WarningCode{WarningIPV6ColonStart, WarningAddressLiteral, WarningIPV6GroupCount, WarningTLD}},
		{"example@[IPv6:z001:0db8:85a3:0000:0000:8a2e:0370:7334]", []WarningCode{WarningAddressLiteral, WarningIPV6BadChar, WarningTLD}},
		{"example@[IPv6:2001:0db8:85a3:0000:0000:8a2e:0370:]", []WarningCode{WarningAddressLiteral, WarningIPV6ColonEnd, WarningTLD}},
	}

	for _, test := range tests {
		result := ParseEmail(test.input)
		if result.IsInvalid() {
			t.Errorf("ParseEmail(%q) failed: %v", test.input, result.Error())
			continue
		}
		got := warningCodes(result)
		if !slices.Equal(got, test.warnings) {
			t.Errorf("ParseEmail(%q) warnings = %v, want %v", test.input, got, test.warnings)
		}
	}
}

func TestUpstreamDomainInvalidEmailsWithErrors(t *testing.T) {
	tests := []struct {
		input       string
		kind        ReasonKind
		code        ReasonCode
		description string
		token       string
	}{
		{"example@", ReasonKindNoDomainPart, 131, "No domain part found", ""},
		{"example@example-.test", ReasonKindDomainHyphened, 144, "S_HYPHEN found in domain", "-"},
		{"example@example\r.test", ReasonKindCRNoLF, 150, "Missing LF after CR", "\r"},
		{"example@example-", ReasonKindDomainHyphened, 144, "S_HYPHEN found in domain", "-"},
		{"example@@example.com", ReasonKindConsecutiveAt, 128, "@ found after another @", "@"},
		{"example@example..test", ReasonKindConsecutiveDot, 132, "Concecutive DOT found", "."},
		{"example@.localhost", ReasonKindDotAtStart, 141, "Starts with a DOT", "."},
		{"example@-localhost", ReasonKindDomainHyphened, 144, "S_HYPHEN found in domain", "-"},
		{"example@localhost.", ReasonKindDotAtEnd, 142, "Dot at the end", ""},
		{"example@comment)localhost", ReasonKindUnOpenedComment, 152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2", ")"},
		{"example@localhost(comment))", ReasonKindUnOpenedComment, 152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2", ")"},
		// Go reports the extra closing parenthesis before scanning the domain suffix.
		{"example@(comment))example.com", ReasonKindUnOpenedComment, 152, "Missing opening comment parentheses - https://tools.ietf.org/html/rfc5322#section-3.2.2", ")"},
		{"example@[[]", ReasonKindExpectingDTEXT, 129, "Expecting DTEXT", "["},
		{"example@exa\rmple.test", ReasonKindCRNoLF, 150, "Missing LF after CR", "\r"},
		{"example@[\r]", ReasonKindCRNoLF, 150, "Missing LF after CR", "["},
		{"example@exam,ple.test", ReasonKindExpectingATEXT, 137, "Expecting ATEXT (Printable US-ASCII). Extended: Invalid token in domain: ,", ","},
		{"test@example.com'", ReasonKindExpectingATEXT, 137, "Expecting ATEXT (Printable US-ASCII). Extended: Invalid token in domain: '", "'"},
		{"example@" + strings.Repeat("ъ", 64) + ".test", ReasonKindLabelTooLong, 245, "Domain \"label\" is longer than 63 characters", "."},
		{"example@" + strings.Repeat("a4t", 22) + ".test", ReasonKindLabelTooLong, 245, "Domain \"label\" is longer than 63 characters", "."},
		{"example@" + strings.Repeat("a4t", 22), ReasonKindLabelTooLong, 245, "Domain \"label\" is longer than 63 characters", ""},
	}

	for _, test := range tests {
		err := ParseEmail(test.input).Error()
		if err == nil || err.Reason.Kind != test.kind || err.Code() != test.code ||
			err.Reason.Description != test.description || err.Token != test.token {
			t.Errorf("ParseEmail(%q) = %#v, want %s (%d) at %q", test.input, err, test.kind, test.code, test.token)
		}
	}
}

func TestUpstreamValidMessageIDs(t *testing.T) {
	inputs := []string{
		"a@b.c+&%$.test",
		"a.b+&%$.c@localhost",
		"a@ä",
	}

	for _, input := range inputs {
		result := ParseMessageID(input)
		if result.IsInvalid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamInvalidMessageIDs(t *testing.T) {
	inputs := []string{
		"example",
		"example@with space",
		"example@example.",
		"example@ex\\ample.",
		"example(comment)@example.com",
		"\r\nFWS@example.com",
	}

	for _, input := range inputs {
		result := ParseMessageID(input)
		if result.IsValid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func TestUpstreamNoWarningsValidEmailsWithoutWarnings(t *testing.T) {
	inputs := []string{
		"example@example.com",
		"example@" + strings.Repeat("ъ", 40) + ".test",
	}

	for _, input := range inputs {
		result := New().Validate(input, NewNoRFCWarningsValidation())
		if result.IsInvalid() {
			t.Errorf("validation of %q returned valid=%t, error=%v", input, result.IsValid(), result.Error())
		}
	}
}

func warningCodes(result Result) []WarningCode {
	warnings := result.Warnings()
	codes := make([]WarningCode, 0, len(warnings))
	for _, warning := range warnings {
		codes = append(codes, warning.Code)
	}
	return codes
}
