package mcp

type Auth struct {
	Type   string   `json:"type,omitempty"`
	Scopes []string `json:"scopes,omitempty"`
}

type Server struct {
	Name        string            `json:"name"`
	Command     string            `json:"command,omitempty"`
	Args        []string          `json:"args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Transport   string            `json:"transport,omitempty"`
	URL         string            `json:"url,omitempty"`
	Image       string            `json:"image,omitempty"`
	PackageRefs []PackageRef      `json:"package_refs,omitempty"`
	Tools       []Tool            `json:"tools,omitempty"`
	Resources   []Resource        `json:"resources,omitempty"`
	Prompts     []Prompt          `json:"prompts,omitempty"`
	Auth        Auth              `json:"auth,omitempty"`
	SourcePath  string            `json:"source_path"`
	SourceLine  int               `json:"source_line,omitempty"`
	Description string            `json:"description,omitempty"`
}

type PackageRef struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Registry string `json:"registry,omitempty"`
	Source   string `json:"source,omitempty"`
}

type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

type Resource struct {
	Name        string `json:"name"`
	URI         string `json:"uri,omitempty"`
	Description string `json:"description,omitempty"`
}

type Prompt struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type ScanTarget struct {
	Path    string   `json:"path"`
	Files   []string `json:"files"`
	Servers []Server `json:"servers"`
}
