package vuln

import (
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"io"
	"testing"
)

func TestNucleiParseOutputSkipsInvalidLines(t *testing.T) {
	engine := NewNucleiEngine("nuclei", "", 0, log.New("ERROR", true, true, io.Discard))
	out := `{"template-id":"test-template","info":{"name":"Test Finding","severity":"medium"},"host":"http://127.0.0.1","port":"80","protocol":"http"}
not-json
{"template-id":"second","info":{"name":"Second","severity":"low"},"host":"http://127.0.0.1:8080","port":"8080","protocol":"http"}`

	results, err := engine.parseOutput(out)
	if err != nil {
		t.Fatalf("parseOutput() error = %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("len(results) = %d, want 2", len(results))
	}
	if results[0].TemplateID != "test-template" || results[1].TemplateID != "second" {
		t.Fatalf("unexpected results: %+v", results)
	}
}

func TestNucleiTargetURLPrefersWebAssetURL(t *testing.T) {
	target := pipeline.ServiceResult{
		Host:    "127.0.0.1",
		Port:    8080,
		Service: "http",
		Extras: map[string]string{
			"url": "http://127.0.0.1:8080/admin/login",
		},
	}

	if got := nucleiTargetURL(target); got != "http://127.0.0.1:8080/admin/login" {
		t.Fatalf("target url = %q", got)
	}
}

func TestNucleiTargetURLBuildsStableFallback(t *testing.T) {
	target := pipeline.ServiceResult{
		Host:    "2001:db8::10",
		Port:    8443,
		Service: "https",
	}

	if got := nucleiTargetURL(target); got != "https://[2001:db8::10]:8443" {
		t.Fatalf("target url = %q", got)
	}
}
