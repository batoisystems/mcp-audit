package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/batoisystems/mcp-audit/internal/mcp"
	"gopkg.in/yaml.v3"
)

var configNames = map[string]bool{
	"claude_desktop_config.json": true,
	"cursor_mcp_config.json":     true,
	"vscode_mcp_config.json":     true,
	"mcp.json":                   true,
	".mcp.json":                  true,
}

func LoadConfig(path string) (mcp.ScanTarget, error) {
	info, err := os.Stat(path)
	if err != nil {
		return mcp.ScanTarget{}, err
	}
	if info.IsDir() {
		return LoadPath(path)
	}
	servers, err := loadFile(path)
	if err != nil {
		return mcp.ScanTarget{}, err
	}
	return mcp.ScanTarget{Path: path, Files: []string{path}, Servers: servers}, nil
}

func LoadPath(root string) (mcp.ScanTarget, error) {
	var files []string
	var servers []mcp.Server
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !isCandidate(path) {
			return nil
		}
		found, err := loadFile(path)
		if err != nil {
			return nil
		}
		if len(found) > 0 {
			files = append(files, path)
			servers = append(servers, found...)
		}
		return nil
	})
	if err != nil {
		return mcp.ScanTarget{}, err
	}
	sort.Strings(files)
	sort.Slice(servers, func(i, j int) bool {
		if servers[i].SourcePath == servers[j].SourcePath {
			return servers[i].Name < servers[j].Name
		}
		return servers[i].SourcePath < servers[j].SourcePath
	})
	return mcp.ScanTarget{Path: root, Files: files, Servers: servers}, nil
}

func isCandidate(path string) bool {
	base := filepath.Base(path)
	if configNames[base] {
		return true
	}
	clean := filepath.ToSlash(path)
	if strings.HasSuffix(clean, "/.vscode/mcp.json") || strings.Contains(clean, "/.mcp/") && strings.HasSuffix(clean, ".json") {
		return true
	}
	if strings.HasSuffix(clean, "package.json") || strings.HasSuffix(clean, "docker-compose.yml") || strings.HasSuffix(clean, "docker-compose.yaml") {
		return true
	}
	return strings.HasSuffix(clean, ".json")
}

func loadFile(path string) ([]mcp.Server, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	base := filepath.Base(path)
	if base == "package.json" {
		return loadPackageJSON(data, path)
	}
	if base == "docker-compose.yml" || base == "docker-compose.yaml" {
		return loadDockerCompose(data, path)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	servers := parseServers(root, path)
	if len(servers) == 0 {
		return nil, nil
	}
	return servers, nil
}

func loadPackageJSON(data []byte, path string) ([]mcp.Server, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	scripts, ok := root["scripts"].(map[string]any)
	if !ok {
		return nil, nil
	}
	var servers []mcp.Server
	for _, name := range sortedKeys(scripts) {
		command, ok := scripts[name].(string)
		if !ok {
			continue
		}
		if !strings.Contains(strings.ToLower(name+" "+command), "mcp") {
			continue
		}
		servers = append(servers, mcp.Server{
			Name:        "package:" + name,
			Command:     "sh",
			Args:        []string{"-c", command},
			PackageRefs: packageRefsFromCommand(command, path),
			Transport:   "stdio",
			SourcePath:  path,
			Description: "package.json script",
		})
	}
	return servers, nil
}

func loadDockerCompose(data []byte, path string) ([]mcp.Server, error) {
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	services, ok := root["services"].(map[string]any)
	if !ok {
		return nil, nil
	}
	var servers []mcp.Server
	for _, name := range sortedKeys(services) {
		service, ok := services[name].(map[string]any)
		if !ok {
			continue
		}
		text := strings.ToLower(name + " " + fmt.Sprint(service["image"]) + " " + fmt.Sprint(service["command"]))
		if !strings.Contains(text, "mcp") {
			continue
		}
		server := mcp.Server{
			Name:       "compose:" + name,
			Command:    stringValue(service["command"], ""),
			Args:       stringSlice(service["command"]),
			Env:        composeEnv(service["environment"]),
			Image:      stringValue(service["image"], ""),
			Transport:  "stdio",
			SourcePath: path,
		}
		if server.Command == "" && len(server.Args) > 0 {
			server.Command = server.Args[0]
			server.Args = server.Args[1:]
		}
		servers = append(servers, server)
	}
	return servers, nil
}

func parseServers(root map[string]any, path string) []mcp.Server {
	var servers []mcp.Server
	if raw, ok := root["mcpServers"].(map[string]any); ok {
		for _, name := range sortedKeys(raw) {
			value := raw[name]
			if server, ok := normalizeServer(name, value, path); ok {
				servers = append(servers, server)
			}
		}
	}
	if raw, ok := root["servers"].(map[string]any); ok {
		for _, name := range sortedKeys(raw) {
			value := raw[name]
			if server, ok := normalizeServer(name, value, path); ok {
				servers = append(servers, server)
			}
		}
	}
	if raw, ok := root["server"].(map[string]any); ok {
		if server, ok := normalizeServer(stringValue(raw["name"], "server"), raw, path); ok {
			servers = append(servers, server)
		}
	}
	return servers
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func composeEnv(v any) map[string]string {
	switch raw := v.(type) {
	case map[string]any:
		return stringMap(raw)
	case []any:
		out := map[string]string{}
		for _, item := range raw {
			parts := strings.SplitN(fmt.Sprint(item), "=", 2)
			if len(parts) == 2 {
				out[parts[0]] = parts[1]
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func normalizeServer(name string, value any, path string) (mcp.Server, bool) {
	obj, ok := value.(map[string]any)
	if !ok {
		return mcp.Server{}, false
	}
	server := mcp.Server{
		Name:       stringValue(obj["name"], name),
		Command:    stringValue(obj["command"], ""),
		Args:       stringSlice(obj["args"]),
		Env:        stringMap(obj["env"]),
		Transport:  strings.ToLower(stringValue(obj["transport"], "")),
		URL:        stringValue(obj["url"], ""),
		SourcePath: path,
	}
	server.Description = stringValue(obj["description"], "")
	if server.Transport == "" {
		if server.URL != "" {
			server.Transport = "http"
		} else if server.Command != "" {
			server.Transport = "stdio"
		}
	}
	server.Tools = toolSlice(obj["tools"])
	server.Resources = resourceSlice(obj["resources"])
	server.Prompts = promptSlice(obj["prompts"])
	server.PackageRefs = packageRefsFromCommand(strings.Join(append([]string{server.Command}, server.Args...), " "), path)
	if authObj, ok := obj["auth"].(map[string]any); ok {
		server.Auth.Type = stringValue(authObj["type"], "")
		server.Auth.Scopes = stringSlice(authObj["scopes"])
	}
	return server, server.Name != "" || server.Command != "" || server.URL != ""
}

func packageRefsFromCommand(command, source string) []mcp.PackageRef {
	fields := strings.Fields(command)
	var refs []mcp.PackageRef
	for i, field := range fields {
		if field != "npx" && field != "npm" && field != "pnpm" && field != "yarn" {
			continue
		}
		registry := "npmjs.com"
		for j := i + 1; j < len(fields); j++ {
			arg := fields[j]
			if strings.HasPrefix(arg, "--registry=") {
				registry = normalizeRegistry(strings.TrimPrefix(arg, "--registry="))
				continue
			}
			if arg == "--registry" {
				if j+1 < len(fields) {
					registry = normalizeRegistry(fields[j+1])
					j++
				}
				continue
			}
			if strings.HasPrefix(arg, "-") || arg == "exec" || arg == "dlx" {
				continue
			}
			name, version := splitPackageVersion(arg)
			refs = append(refs, mcp.PackageRef{Type: "npm", Name: name, Version: version, Registry: registry, Source: source})
			break
		}
	}
	return refs
}

func normalizeRegistry(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Host != "" {
		return strings.TrimPrefix(strings.ToLower(parsed.Host), "www.")
	}
	return strings.TrimPrefix(strings.ToLower(strings.Trim(value, "/")), "www.")
}

func splitPackageVersion(value string) (string, string) {
	if strings.HasPrefix(value, "@") {
		parts := strings.Split(value[1:], "@")
		if len(parts) == 2 {
			return "@" + parts[0], parts[1]
		}
		return value, ""
	}
	name, version, ok := strings.Cut(value, "@")
	if ok {
		return name, version
	}
	return value, ""
}

func stringValue(v any, fallback string) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fallback
}

func stringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func stringMap(v any) map[string]string {
	raw, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for key, value := range raw {
		if s, ok := value.(string); ok {
			out[key] = s
		} else {
			out[key] = fmt.Sprint(value)
		}
	}
	return out
}

func toolSlice(v any) []mcp.Tool {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []mcp.Tool
	for _, item := range raw {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tool := mcp.Tool{Name: stringValue(obj["name"], ""), Description: stringValue(obj["description"], "")}
		if schema, ok := obj["inputSchema"].(map[string]any); ok {
			tool.InputSchema = schema
		}
		if tool.Name != "" {
			out = append(out, tool)
		}
	}
	return out
}

func resourceSlice(v any) []mcp.Resource {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []mcp.Resource
	for _, item := range raw {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		resource := mcp.Resource{Name: stringValue(obj["name"], ""), URI: stringValue(obj["uri"], ""), Description: stringValue(obj["description"], "")}
		if resource.Name != "" || resource.URI != "" {
			out = append(out, resource)
		}
	}
	return out
}

func promptSlice(v any) []mcp.Prompt {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []mcp.Prompt
	for _, item := range raw {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		prompt := mcp.Prompt{Name: stringValue(obj["name"], ""), Description: stringValue(obj["description"], "")}
		if prompt.Name != "" {
			out = append(out, prompt)
		}
	}
	return out
}

var ErrNoConfig = errors.New("no MCP configuration found")
