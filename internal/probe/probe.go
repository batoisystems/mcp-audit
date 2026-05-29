package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/batoisystems/mcp-audit/internal/mcp"
)

const maxStdioFrameBytes = 1 << 20

type Result struct {
	URL        string          `json:"url,omitempty"`
	Command    string          `json:"command,omitempty"`
	Mode       string          `json:"mode"`
	Reachable  bool            `json:"reachable"`
	Status     string          `json:"status,omitempty"`
	Initialize json.RawMessage `json:"initialize,omitempty"`
	Tools      json.RawMessage `json:"tools,omitempty"`
	ToolPages  int             `json:"tool_pages,omitempty"`
	Resources  json.RawMessage `json:"resources,omitempty"`
	Prompts    json.RawMessage `json:"prompts,omitempty"`
	Error      string          `json:"error,omitempty"`
}

func DiscoverHTTP(ctx context.Context, url string) Result {
	result := Result{URL: url, Mode: "http-discovery"}
	client := http.Client{Timeout: 10 * time.Second}
	initResponse, status, err := call(ctx, client, url, mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "mcp-audit",
				"version": "0.1.0-dev",
			},
		},
	})
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Reachable = true
	result.Status = status
	result.Initialize = initResponse
	if responseHasError(initResponse) {
		result.Error = "initialize returned JSON-RPC error"
		return result
	}
	toolsResponse, pages, status, err := listTools(ctx, client, url)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Status = status
	result.Tools = toolsResponse
	result.ToolPages = pages
	if responseHasError(toolsResponse) {
		result.Error = "tools/list returned JSON-RPC error"
		return result
	}
	result.Resources = optionalList(ctx, client, url, "resources/list", "resources")
	result.Prompts = optionalList(ctx, client, url, "prompts/list", "prompts")
	return result
}

func listTools(ctx context.Context, client http.Client, url string) (json.RawMessage, int, string, error) {
	return listPaginated(ctx, client, url, "tools/list", "tools", 2)
}

func optionalList(ctx context.Context, client http.Client, url string, method, resultKey string) json.RawMessage {
	response, _, _, err := listPaginated(ctx, client, url, method, resultKey, 100)
	if err != nil {
		payload, marshalErr := json.Marshal(map[string]any{"jsonrpc": "2.0", "error": map[string]any{"message": err.Error()}})
		if marshalErr != nil {
			return nil
		}
		return payload
	}
	return response
}

func listPaginated(ctx context.Context, client http.Client, url, method, resultKey string, firstID int) (json.RawMessage, int, string, error) {
	var tools []any
	cursor := ""
	status := ""
	pages := 0
	for pages < 20 {
		pages++
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		response, nextStatus, err := call(ctx, client, url, mcp.JSONRPCRequest{JSONRPC: "2.0", ID: firstID + pages - 1, Method: method, Params: params})
		status = nextStatus
		if err != nil {
			return nil, pages, status, err
		}
		if responseHasError(response) {
			return response, pages, status, nil
		}
		var envelope struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Result  map[string]any `json:"result"`
		}
		if err := json.Unmarshal(response, &envelope); err != nil {
			return response, pages, status, nil
		}
		if items, ok := envelope.Result[resultKey].([]any); ok {
			tools = append(tools, items...)
		}
		cursor, _ = envelope.Result["nextCursor"].(string)
		if cursor == "" {
			break
		}
	}
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": firstID, "result": map[string]any{resultKey: tools}})
	if err != nil {
		return nil, pages, status, err
	}
	return payload, pages, status, nil
}

func call(ctx context.Context, client http.Client, url string, requestPayload mcp.JSONRPCRequest) (json.RawMessage, string, error) {
	payload, err := json.Marshal(requestPayload)
	if err != nil {
		return nil, "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, "", err
	}
	request.Header.Set("content-type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, response.Status, err
	}
	if json.Valid(body) {
		return json.RawMessage(body), response.Status, nil
	}
	return json.RawMessage(fmt.Sprintf("%q", string(body))), response.Status, nil
}

func DiscoverStdio(ctx context.Context, commandLine string, timeout time.Duration) Result {
	return discoverStdio(ctx, commandLine, timeout, []string{"PATH=" + os.Getenv("PATH")})
}

func discoverStdio(ctx context.Context, commandLine string, timeout time.Duration, env []string) Result {
	result := Result{Command: commandLine, Mode: "stdio-discovery"}
	parts := strings.Fields(commandLine)
	if len(parts) == 0 {
		result.Error = "empty stdio command"
		return result
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(ctx, parts[0], parts[1:]...)
	command.Env = env
	stdin, err := command.StdinPipe()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		result.Error = err.Error()
		return result
	}
	reader := bufio.NewReader(stdout)
	initRequest := mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
		Params: map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "mcp-audit", "version": "0.1.0-dev"},
		},
	}
	initResponse, err := stdioCall(stdin, reader, initRequest)
	if err != nil {
		result.Error = err.Error()
		_ = command.Process.Kill()
		_ = command.Wait()
		return result
	}
	result.Reachable = true
	result.Initialize = initResponse
	if responseHasError(initResponse) {
		result.Error = "initialize returned JSON-RPC error"
		_ = command.Process.Kill()
		_ = command.Wait()
		return result
	}
	_ = writeFrame(stdin, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`))
	toolsResponse, err := stdioCall(stdin, reader, mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/list", Params: map[string]any{}})
	if err != nil {
		result.Error = err.Error()
		_ = command.Process.Kill()
		_ = command.Wait()
		return result
	}
	result.Tools = toolsResponse
	if responseHasError(toolsResponse) {
		result.Error = "tools/list returned JSON-RPC error"
	}
	_ = stdin.Close()
	if err := command.Wait(); err != nil && ctx.Err() != context.DeadlineExceeded {
		result.Error = strings.TrimSpace(stderr.String())
		if result.Error == "" {
			result.Error = err.Error()
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		result.Error = "stdio probe timed out"
	}
	return result
}

func responseHasError(payload json.RawMessage) bool {
	var response struct {
		Error any `json:"error"`
	}
	if err := json.Unmarshal(payload, &response); err != nil {
		return false
	}
	return response.Error != nil
}

func stdioCall(stdin io.Writer, reader *bufio.Reader, request mcp.JSONRPCRequest) (json.RawMessage, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(stdin, payload); err != nil {
		return nil, err
	}
	return readFrame(reader)
}

func writeFrame(writer io.Writer, payload []byte) error {
	_, err := fmt.Fprintf(writer, "Content-Length: %d\r\n\r\n%s", len(payload), payload)
	return err
}

func readFrame(reader *bufio.Reader) (json.RawMessage, error) {
	contentLength := 0
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), "content-length") {
			parsed, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return nil, err
			}
			contentLength = parsed
		}
	}
	if contentLength <= 0 {
		return nil, fmt.Errorf("missing content-length")
	}
	if contentLength > maxStdioFrameBytes {
		return nil, fmt.Errorf("content-length %d exceeds maximum %d", contentLength, maxStdioFrameBytes)
	}
	payload := make([]byte, contentLength)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	if !json.Valid(payload) {
		return nil, fmt.Errorf("invalid json-rpc frame")
	}
	return json.RawMessage(payload), nil
}
