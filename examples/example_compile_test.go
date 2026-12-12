// Package examples checks the runnable programs generated from crypt's GoDoc.
package examples

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "goforj.dev/crypt/v2"
)

// TestExamples verifies the same command and output readers see in the documentation.
func TestExamples(t *testing.T) {
	files, err := filepath.Glob("*/main.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("find generated examples: %v", err)
	}
	for _, file := range files {
		t.Run(filepath.Dir(file), func(t *testing.T) {
			t.Parallel()
			source, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			want := exampleOutput(string(source))
			if want == "" {
				t.Fatal("include expected output after the final call")
			}
			cmd := exec.Command("go", "run", file)
			cmd.Env = append(os.Environ(), "APP_KEY=", "APP_PREVIOUS_KEYS=")
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("go run %s: %v", file, err)
			}
			if strings.TrimSpace(string(output)) != want {
				t.Fatal("program output differs from the documented result")
			}
		})
	}
}

// exampleOutput reads the trailing output comments in the generated main function.
func exampleOutput(source string) string {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(source), "}"))
	lines := strings.Split(body, "\n")
	i := len(lines)
	for i > 0 {
		value, ok := strings.CutPrefix(strings.TrimSpace(lines[i-1]), "// ")
		if !ok {
			break
		}
		i--
		lines[i] = value
	}
	return strings.Join(lines[i:], "\n")
}
