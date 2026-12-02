package binding_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jandigitrust/confido/binding"
)

func copyFile(t *testing.T, source, target string) {
	t.Helper()
	from, err := os.Open(source)
	if err != nil {
		t.Fatal("install input")
	}
	defer from.Close()
	to, err := os.Create(target)
	if err != nil {
		t.Fatal("install output")
	}
	_, err = io.Copy(to, from)
	closeErr := to.Close()
	if err != nil || closeErr != nil {
		t.Fatal("install copy")
	}
}
func TestInstalledBindingABI(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	library := filepath.Join(dir, "libconfido.so")
	if source := os.Getenv("CONFIDO_SNAPSHOT_LIBRARY"); source != "" {
		copyFile(t, source, library)
		copyFile(t, filepath.Join(filepath.Dir(source), "libconfido.h"), filepath.Join(dir, "libconfido.h"))
	} else {
		command := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-buildmode=c-shared", "-o", library, "./cmd/libconfido")
		command.Dir = root
		if command.Run() != nil {
			t.Fatal("binding C artifact build")
		}
	}
	vector := filepath.Join(dir, "vector.json")
	copyFile(t, filepath.Join(root, "binding/testdata/legacy-v1.json"), vector)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("Python host")
	}
	command := exec.CommandContext(t.Context(), python, filepath.Join(root, "tests/integration/binding_abi.py"), library, vector)
	command.Dir = dir
	command.Env = append(os.Environ(), "PATH=/no-native-workers")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("installed binding ABI host: %s", output)
	}
	compiler, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal("C compiler")
	}
	example := filepath.Join(dir, "binding-client")
	command = exec.CommandContext(t.Context(), compiler, "-Wall", "-Wextra", "-Werror", "-I", dir, filepath.Join(root, "examples/session-binding.c"), library, "-Wl,-rpath,"+dir, "-o", example)
	if command.Run() != nil {
		t.Fatal("installed C example/header compile")
	}
	_, f := legacy(t)
	config, request := filepath.Join(dir, "configuration.json"), filepath.Join(dir, "prepare.json")
	raw, _ := json.Marshal(f.Prepare)
	if os.WriteFile(config, f.Configuration, 0600) != nil || os.WriteFile(request, raw, 0600) != nil {
		t.Fatal("example inputs")
	}
	command = exec.CommandContext(t.Context(), example, config, request)
	command.Dir = dir
	command.Env = append(os.Environ(), "PATH=/no-native-workers")
	output, err := command.Output()
	if err != nil {
		t.Fatal("installed C example execution")
	}
	var result binding.Prepared
	if json.Unmarshal(output, &result) != nil || result.Exporter.Label != binding.ExporterLabel || result.Exporter.Length != 32 ||
		!bytes.Equal(result.Exporter.Context, f.Context) || !bytes.Equal(result.RequestBody, f.Request) || !bytes.Equal(result.State, f.State) {
		t.Fatal("C example changed the expected prepare result")
	}
}
