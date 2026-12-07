package log

import (
	"bytes"
	"strings"
	"testing"
)

func TestErrorsRemainVisibleAtDefaultLevel(t *testing.T) {
	for _, silent := range []bool{false, true} {
		var output bytes.Buffer
		logger := New(LevelSuccess, true, silent, &output)
		logger.Errorf("scan timeout")
		logger.Debug("debug-only detail")
		if !strings.Contains(output.String(), "scan timeout") {
			t.Fatalf("error hidden at default level, silent=%t: %s", silent, output.String())
		}
		if strings.Contains(output.String(), "debug-only detail") {
			t.Fatal("debug details should remain hidden")
		}
	}
}
