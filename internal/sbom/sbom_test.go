package sbom

import (
	"testing"
	"time"
)

func TestGenerateCycloneDXFromSampleConfigs(t *testing.T) {
	bom, err := Generate("../../examples/sample-configs", time.Date(2026, 5, 29, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected BOM header: %#v", bom)
	}
	foundImage := false
	for _, component := range bom.Components {
		if component.Type == "container" && component.Name == "example/mcp-db" && component.Version == "latest" {
			foundImage = true
		}
	}
	if !foundImage {
		t.Fatalf("expected docker compose image component: %#v", bom.Components)
	}
}
