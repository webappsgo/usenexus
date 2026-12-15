package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSizeAcceptsSupportedUnitsOnly(t *testing.T) {
	for _, test := range []struct {
		input string
		want  int64
	}{
		{input: "2MB", want: 2 << 20},
		{input: " 3gb ", want: 3 << 30},
	} {
		got, ok := parseSize(test.input)
		if !ok || got != test.want {
			t.Errorf("parseSize(%q) = %d, %t; want %d, true", test.input, got, ok, test.want)
		}
	}
	for _, input := range []string{"", "0MB", "-1GB", "2KB", "999999999999999999999GB"} {
		if _, ok := parseSize(input); ok {
			t.Errorf("parseSize(%q) accepted invalid size", input)
		}
	}
}

func TestFirstPrevUsesValidFirstEntryOrZeroHash(t *testing.T) {
	directory := auditTempDir(t)
	missing := firstPrev(filepath.Join(directory, "missing"))
	if missing != zeroHash {
		t.Fatalf("missing first previous hash = %q", missing)
	}
	validPath := filepath.Join(directory, "valid.log")
	valid := `{"prev":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}` + "\n"
	if err := os.WriteFile(validPath, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	if got := firstPrev(validPath); got != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatalf("first previous hash = %q", got)
	}
	for index, contents := range []string{"not json\n", `{"prev":"short"}` + "\n"} {
		path := filepath.Join(directory, "invalid-"+string(rune('0'+index))+".log")
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if got := firstPrev(path); got != zeroHash {
			t.Errorf("invalid previous hash = %q", got)
		}
	}
}

func TestSanitizeHandlesNestedMapsAndSensitiveKeys(t *testing.T) {
	clean := sanitize(map[string]any{
		"credentials": map[string]string{"api_token": "private"},
		"username":    "alice",
		"items":       []any{map[string]any{"password": "private"}, "visible"},
	})
	result, ok := clean.(map[string]any)
	if !ok {
		t.Fatalf("sanitized value type = %T", clean)
	}
	items := result["items"].([]any)
	if result["credentials"] != "[redacted]" || result["username"] != "alice" || items[0].(map[string]any)["password"] != "[redacted]" || items[1] != "visible" {
		t.Fatalf("sanitized nested map = %#v", result)
	}
}

func auditTempDir(t *testing.T) string {
	t.Helper()
	root := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "usenexus-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
