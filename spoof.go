package emailvalidation

import (
	"context"
	"math/bits"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Skeleton computes the UTS #39 confusable skeleton of a string.
// For example, Skeleton("раураl") equals Skeleton("paypal").
func Skeleton(s string) string {
	var mapped strings.Builder
	for _, char := range canonicalDecomposition(s) {
		index := sort.Search(len(unicodeConfusables), func(i int) bool {
			return unicodeConfusables[i].src >= char
		})
		if index < len(unicodeConfusables) && unicodeConfusables[index].src == char {
			mapped.WriteString(unicodeConfusables[index].dst)
		} else {
			mapped.WriteRune(char)
		}
	}
	return canonicalDecomposition(mapped.String())
}

// AreConfusable reports whether two strings have identical UTS #39 skeletons.
func AreConfusable(a, b string) bool { return Skeleton(a) == Skeleton(b) }

func canonicalDecomposition(s string) string {
	normalized := norm.NFD.String(s)
	const graphemeJoiner = "\u034f"
	if strings.Count(normalized, graphemeJoiner) == strings.Count(s, graphemeJoiner) {
		return normalized
	}

	// x/text emits stream-safe NFD, inserting CGJs in long combining runs.
	// UTS #39 needs canonical NFD, so decompose each rune and stably order its
	// combining marks by canonical combining class without inserting barriers.
	var output strings.Builder
	var marks [256][]rune
	var used [4]uint64
	flush := func() {
		for wordIndex, word := range used {
			for word != 0 {
				bit := bits.TrailingZeros64(word)
				class := wordIndex*64 + bit
				for _, char := range marks[class] {
					output.WriteRune(char)
				}
				marks[class] = marks[class][:0]
				word &= word - 1
			}
		}
		used = [4]uint64{}
	}

	for _, char := range s {
		for _, decomposed := range norm.NFD.String(string(char)) {
			class := norm.NFD.PropertiesString(string(decomposed)).CCC()
			if class == 0 {
				flush()
				output.WriteRune(decomposed)
			} else {
				marks[class] = append(marks[class], decomposed)
				used[class/64] |= 1 << (class % 64)
			}
		}
	}
	flush()
	return output.String()
}

type scriptSet [(len(scriptNames) + 63) / 64]uint64

func (set *scriptSet) add(id scriptID) {
	set[id/64] |= 1 << (id % 64)
}

func (set scriptSet) intersects(other scriptSet) bool {
	for i := range set {
		if set[i]&other[i] != 0 {
			return true
		}
	}
	return false
}

func (set *scriptSet) intersect(other scriptSet) {
	for i := range set {
		set[i] &= other[i]
	}
}

func (set *scriptSet) union(other scriptSet) {
	for i := range set {
		set[i] |= other[i]
	}
}

func (set scriptSet) hasSingleScript() bool {
	count := 0
	for _, word := range set {
		count += bits.OnesCount64(word)
	}
	return count == 1
}

func scriptsFor(char rune) scriptSet {
	var set scriptSet
	ext := sort.Search(len(unicodeSCXRanges), func(i int) bool { return unicodeSCXRanges[i].hi >= char })
	if ext < len(unicodeSCXRanges) && unicodeSCXRanges[ext].lo <= char {
		info := unicodeSCXRanges[ext]
		for _, id := range unicodeSCXPool[info.offset : int(info.offset)+int(info.length)] {
			if id > scriptInherited {
				set.add(id)
			}
		}
		return set
	}
	index := sort.Search(len(unicodeScriptRanges), func(i int) bool { return unicodeScriptRanges[i].hi >= char })
	if index < len(unicodeScriptRanges) {
		info := unicodeScriptRanges[index]
		if info.lo <= char && info.script > scriptInherited {
			set.add(info.script)
		}
	}
	return set
}

// DetectScripts returns the resolved scripts in Unicode table order. Common
// and Inherited characters with no script extensions do not contribute a script.
func DetectScripts(s string) []string {
	var possible, present scriptSet
	var ambiguous []scriptSet
	first := true
	for _, char := range s {
		scripts := scriptsFor(char)
		if scripts == (scriptSet{}) {
			continue
		}
		if scripts.hasSingleScript() {
			present.union(scripts)
		} else {
			ambiguous = append(ambiguous, scripts)
		}
		if first {
			possible, first = scripts, false
		} else {
			possible.intersect(scripts)
		}
	}
	if possible != (scriptSet{}) {
		present = possible
	} else {
		known := present
		for _, scripts := range ambiguous {
			if !known.intersects(scripts) {
				present.union(scripts)
			}
		}
	}
	var names []string
	for i, name := range scriptNames {
		if present[i/64]&(1<<(i%64)) != 0 {
			names = append(names, name)
		}
	}
	return names
}

var highlyRestrictiveProfiles = [...]scriptSet{
	makeScriptSet(scriptLatin, scriptHan, scriptHiragana, scriptKatakana),
	makeScriptSet(scriptLatin, scriptHan, scriptHangul),
	makeScriptSet(scriptLatin, scriptHan, scriptBopomofo),
}

func makeScriptSet(ids ...scriptID) scriptSet {
	var set scriptSet
	for _, id := range ids {
		set.add(id)
	}
	return set
}

// HasMixedScripts reports whether a string fails the UTS #39 single-script
// and Highly Restrictive script checks. For example, "aа" mixes Latin and
// Cyrillic, while "a漢字カナ" fits the Japanese profile.
func HasMixedScripts(s string) bool {
	profiles := highlyRestrictiveProfiles
	var possible scriptSet
	first := true
	for _, char := range s {
		scripts := scriptsFor(char)
		if scripts == (scriptSet{}) {
			continue
		}
		if first {
			possible, first = scripts, false
		} else {
			possible.intersect(scripts)
		}
		for i, profile := range profiles {
			if !profile.intersects(scripts) {
				profiles[i] = scriptSet{}
			}
		}
		if possible == (scriptSet{}) && profiles == ([len(highlyRestrictiveProfiles)]scriptSet{}) {
			return true
		}
	}
	return false
}

// SpoofOption configures SpoofCheckValidation.
type SpoofOption func(*spoofConfig)

// WithInvisibleCheck adds checks for listed invisible and bidirectional
// formatting characters when enabled.
func WithInvisibleCheck(enabled bool) SpoofOption {
	return func(config *spoofConfig) { config.checkInvisible = enabled }
}

type confusableTarget struct {
	address  string
	skeleton string
	folded   string
}

// WithConfusableTargets adds protected addresses to the spoof check. For
// example, WithConfusableTargets("alias@example.com") detects lookalikes of
// that address. An exact match to a protected address is allowed.
func WithConfusableTargets(targets ...string) SpoofOption {
	protected := make([]confusableTarget, 0, len(targets))
	for _, address := range targets {
		protected = append(protected, confusableTarget{
			address: address, skeleton: Skeleton(address), folded: Skeleton(strings.ToLower(address)),
		})
	}
	return func(config *spoofConfig) { config.targets = append(config.targets, protected...) }
}

// SpoofCheckValidation rejects unsafe script mixes and malformed UTF-8.
// PHP equivalent: Egulias\EmailValidator\Validation\Extra\SpoofCheckValidation.
type SpoofCheckValidation struct {
	config spoofConfig
}

type spoofConfig struct {
	checkInvisible bool
	targets        []confusableTarget
}

// NewSpoofCheckValidation constructs a Unicode spoof strategy.
func NewSpoofCheckValidation(opts ...SpoofOption) *SpoofCheckValidation {
	var config spoofConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&config)
		}
	}
	return &SpoofCheckValidation{config: config}
}

// Validate checks UTF-8, scripts, and any configured invisibles or protected
// addresses. Malformed UTF-8 yields ReasonKindSpoofEmail.
// PHP equivalent: Egulias\EmailValidator\Validation\Extra\SpoofCheckValidation::isValid.
func (v *SpoofCheckValidation) Validate(_ context.Context, email string) Result {
	switch {
	case len(email) > DefaultMaxInputBytes:
		return Result{err: invalidEmail(ReasonKindInputTooLong, "", "")}
	case !utf8.ValidString(email):
		return Result{err: invalidEmail(ReasonKindSpoofEmail, "", "Invalid UTF-8")}
	case HasMixedScripts(email):
		return Result{err: invalidEmail(ReasonKindSpoofEmail, "", "Mixed scripts")}
	case v.config.checkInvisible && strings.ContainsFunc(email, invisible):
		return Result{err: invalidEmail(ReasonKindSpoofEmail, "", "Invisible formatting character")}
	case len(v.config.targets) == 0:
		return Result{}
	}

	skeleton, folded := Skeleton(email), Skeleton(strings.ToLower(email))
	for _, target := range v.config.targets {
		if email == target.address {
			return Result{}
		}
	}
	for _, target := range v.config.targets {
		if skeleton == target.skeleton || folded == target.folded {
			return Result{err: invalidEmail(ReasonKindSpoofEmail, "", "Confusable with a protected address")}
		}
	}
	return Result{}
}

func invisible(char rune) bool {
	switch {
	case char >= 0x200b && char <= 0x200f,
		char >= 0x202a && char <= 0x202e,
		char >= 0x2060 && char <= 0x2069:
		return true
	default:
		return char == 0xfeff || char == 0x00ad || char == 0x034f || char == 0x061c
	}
}
