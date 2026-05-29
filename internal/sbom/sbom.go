package sbom

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/batoisystems/mcp-audit/internal/app"
	"gopkg.in/yaml.v3"
)

type BOM struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    Metadata    `json:"metadata"`
	Components  []Component `json:"components"`
}

type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      []Tool     `json:"tools"`
	Component  Component  `json:"component"`
	Properties []Property `json:"properties,omitempty"`
}

type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Component struct {
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PackageURL string     `json:"purl,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func Generate(path string, now time.Time) (BOM, error) {
	if path == "" {
		path = "."
	}
	root, err := filepath.Abs(path)
	if err != nil {
		return BOM{}, err
	}
	bom := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: Metadata{
			Timestamp:  now.UTC().Format(time.RFC3339),
			Tools:      []Tool{{Vendor: "mcp-audit", Name: app.Name, Version: app.Version}},
			Component:  Component{Type: "application", Name: filepath.Base(root)},
			Properties: []Property{{Name: "mcp-audit:source_path", Value: root}},
		},
	}
	if commit := gitCommit(root); commit != "" {
		bom.Metadata.Properties = append(bom.Metadata.Properties, Property{Name: "mcp-audit:git_commit", Value: commit})
	}
	components, err := discover(root)
	if err != nil {
		return BOM{}, err
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Type == components[j].Type {
			return components[i].Name < components[j].Name
		}
		return components[i].Type < components[j].Type
	})
	bom.Components = components
	return bom, nil
}

func WriteJSON(bom BOM, out io.Writer) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(bom)
}

func discover(root string) ([]Component, error) {
	var components []Component
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		switch filepath.Base(path) {
		case "go.mod":
			found, err := componentsFromGoMod(path)
			if err != nil {
				return err
			}
			components = append(components, found...)
		case "package.json":
			found, err := componentsFromPackageJSON(path)
			if err != nil {
				return err
			}
			components = append(components, found...)
		case "docker-compose.yml", "docker-compose.yaml":
			found, err := componentsFromCompose(path)
			if err != nil {
				return err
			}
			components = append(components, found...)
		}
		return nil
	})
	return components, err
}

func componentsFromGoMod(path string) ([]Component, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var components []Component
	inRequireBlock := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequireBlock {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		components = append(components, Component{
			Type:       "library",
			Name:       fields[0],
			Version:    fields[1],
			PackageURL: "pkg:golang/" + fields[0] + "@" + fields[1],
			Properties: []Property{{Name: "mcp-audit:source_file", Value: path}},
		})
	}
	return components, scanner.Err()
}

func componentsFromPackageJSON(path string) ([]Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	var components []Component
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		deps, ok := root[section].(map[string]any)
		if !ok {
			continue
		}
		for name, version := range deps {
			versionText := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(toString(version)), "^"), "~"), ">="), "=")
			components = append(components, Component{
				Type:       "library",
				Name:       name,
				Version:    versionText,
				PackageURL: "pkg:npm/" + name + "@" + versionText,
				Properties: []Property{{Name: "mcp-audit:source_file", Value: path}, {Name: "mcp-audit:npm_section", Value: section}},
			})
		}
	}
	return components, nil
}

func componentsFromCompose(path string) ([]Component, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	services, ok := root["services"].(map[string]any)
	if !ok {
		return nil, nil
	}
	var components []Component
	for serviceName, raw := range services {
		service, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		image := toString(service["image"])
		if image == "" {
			continue
		}
		name, version := splitImage(image)
		components = append(components, Component{
			Type:       "container",
			Name:       name,
			Version:    version,
			PackageURL: "pkg:docker/" + name + "@" + version,
			Properties: []Property{{Name: "mcp-audit:source_file", Value: path}, {Name: "mcp-audit:compose_service", Value: serviceName}, {Name: "mcp-audit:docker_image", Value: image}},
		})
	}
	return components, nil
}

func splitImage(image string) (string, string) {
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash {
		return image[:lastColon], image[lastColon+1:]
	}
	return image, "latest"
}

func gitCommit(root string) string {
	command := exec.Command("git", "-C", root, "rev-parse", "HEAD")
	output, err := command.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func toString(value any) string {
	if value == nil {
		return ""
	}
	if s, ok := value.(string); ok {
		return s
	}
	return strings.TrimSpace(fmt.Sprint(value))
}
