package geo

import "testing"

func TestResolveCodeSimplifiedTraditionalAndEnglish(t *testing.T) {
	cases := map[string]string{
		"美国":            "US",
		"中国":            "CN",
		"中国香港":          "HK",
		"澳大利亚":          "AU",
		"澳大利亞":          "AU",
		"義大利":           "IT",
		"葉門":            "YE",
		"United States": "US",
		"South Korea":   "KR",
		"Czechia":       "CZ",
	}
	for name, want := range cases {
		if got := ResolveCode(name); got != want {
			t.Errorf("ResolveCode(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestResolveCodeUnknownReturnsEmpty(t *testing.T) {
	for _, name := range []string{"", "not-a-country", "美", " 美国", "UNITED STATES"} {
		if got := ResolveCode(name); got != "" {
			t.Errorf("ResolveCode(%q) = %q, want empty", name, got)
		}
	}
}

// TestCodeToChineseIsReversible pins the contract that a display name produced
// by the resolver can always be resolved back to its own code.
func TestCodeToChineseIsReversible(t *testing.T) {
	for code, name := range CodeToChinese {
		if got := ResolveCode(name); got != code {
			t.Errorf("CodeToChinese[%q] = %q but ResolveCode(%q) = %q", code, name, name, got)
		}
	}
}

func TestEnglishNameCodesAreWellFormed(t *testing.T) {
	for name, code := range EnglishNameToCode {
		if len(code) != 2 {
			t.Errorf("EnglishNameToCode[%q] = %q, want 2-letter ISO code", name, code)
		}
		for _, r := range code {
			if r < 'A' || r > 'Z' {
				t.Errorf("EnglishNameToCode[%q] = %q, want uppercase ASCII", name, code)
			}
		}
	}
}

func TestChineseNameToCodeHasNoEmptyEntries(t *testing.T) {
	for name, code := range ChineseNameToCode {
		if name == "" || code == "" {
			t.Errorf("empty entry in ChineseNameToCode: %q -> %q", name, code)
		}
	}
}
