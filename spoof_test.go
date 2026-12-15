package emailvalidation

import (
	"slices"
	"strings"
	"testing"
)

func TestSpoofScripts(t *testing.T) {
	strategy := NewSpoofCheckValidation()
	for _, test := range []struct {
		input string
		mixed bool
	}{
		{"Кириллица@Кириллица", false},
		{"latin漢字ひらがなカタカナ@example.com", false},
		{"latin漢字조선말@example.com", false},
		{"latin漢字ㄅㄆㄇㄈ@example.com", false},
		{"ひーら@漢字", false},
		{"a\u0301@example.com", false},
		{"1_23", false},
		{"Кириллицаlatin漢字ひらがなカタカナ", true},
		{"LatinКириллица@example.com", true},
		{"latinΕλληνικά@example.com", true},
		{"العربية@example.com", true},
		{"ひらがな조선말@example.com", true},
		{"カタカナ조선말", true},
		{"ㄅㄆカタカナ", true},
	} {
		if got := HasMixedScripts(test.input); got != test.mixed {
			t.Errorf("HasMixedScripts(%q) = %t", test.input, got)
		}
		if result := strategy.Validate(t.Context(), test.input); result.IsInvalid() != test.mixed {
			t.Errorf("SpoofCheckValidation(%q) = %v", test.input, result.Error())
		}
	}
	for value, want := range map[string][]string{
		"á@example.com": {"Latin"},
		"ひー한":           {"Hiragana", "Hangul"},
		"ひーら":           {"Hiragana"},
		"カー":            {"Katakana"},
		"ー":             {"Hiragana", "Katakana"},
		"a漢カ":           {"Latin", "Han", "Katakana"},
		"1_23":          nil,
	} {
		if got := DetectScripts(value); !slices.Equal(got, want) {
			t.Errorf("DetectScripts(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestSkeleton(t *testing.T) {
	for _, test := range []struct{ first, second string }{
		{"pаypal", "paypal"},
		{"раураl", "paypal"},
		{"sаmple@example.com", "sample@example.com"},
		{"rn", "m"},
		{"é", "e\u0301"},
		{"가", "\u1100\u1161"},
		{"a" + strings.Repeat("\u0301", 40) + "\u0327", "a\u0327" + strings.Repeat("\u0301", 40)},
	} {
		if !AreConfusable(test.first, test.second) {
			t.Errorf("expected matching skeletons for %q and %q: %q, %q", test.first, test.second, Skeleton(test.first), Skeleton(test.second))
		}
	}
	if AreConfusable("q", "z") {
		t.Error("q and z have distinct skeletons")
	}
	if strings.ContainsRune(Skeleton("a"+strings.Repeat("\u0301", 40)), '\u034f') {
		t.Error("canonical NFD must not insert a stream-safety character")
	}
}

func TestSpoofOptions(t *testing.T) {
	defaultStrategy := NewSpoofCheckValidation()
	strict := NewSpoofCheckValidation(WithInvisibleCheck(true), WithConfusableTargets("alias@example.com", "m@example.com"))
	for _, char := range []rune{
		0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
		0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2065, 0x2066, 0x2067, 0x2068, 0x2069,
		0xfeff, 0x00ad, 0x034f, 0x061c,
	} {
		email := "al" + string(char) + "ias@example.com"
		if err := strict.Validate(t.Context(), email).Error(); err == nil || err.Reason.Kind != ReasonKindSpoofEmail || err.Code() != 298 {
			t.Errorf("configured invisible check of %U: %v", char, err)
		}
	}
	if got := defaultStrategy.Validate(t.Context(), "al\u200dias@example.com"); got.IsInvalid() {
		t.Errorf("default invisible behavior: %v", got.Error())
	}
	for _, email := range []string{"rn@example.com", "RN@EXAMPLE.COM", "аlias@example.com", "alias\xff@example.com"} {
		if err := strict.Validate(t.Context(), email).Error(); err == nil || err.Reason.Kind != ReasonKindSpoofEmail {
			t.Errorf("spoof input %q: %v", email, err)
		}
	}
	for _, email := range []string{"alias@example.com", "m@example.com", "other@example.com"} {
		if got := strict.Validate(t.Context(), email); got.IsInvalid() {
			t.Errorf("clean email %q: %v", email, got.Error())
		}
	}
}
