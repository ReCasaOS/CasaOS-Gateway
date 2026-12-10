package common

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `casaos-gateway -v` answers what the release build stamped, not the default: every
// go build in the release workflow must carry the stamp.
func TestTheReleaseBuildStampsTheVersion(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}

	builds, stamped := 0, 0
	for _, line := range strings.Split(string(workflow), "\n") {
		if !strings.Contains(line, "-ldflags") {
			continue
		}
		builds++
		if strings.Contains(line, "-X github.com/ReCasaOS/CasaOS-Gateway/common.Version=${RELEASE_TAG#v}") {
			stamped++
		}
	}

	if builds == 0 || stamped != builds {
		t.Errorf("%d of %d release builds stamp the version", stamped, builds)
	}
}
