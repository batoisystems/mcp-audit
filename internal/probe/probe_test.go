package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDiscoverHTTPSendsInitializeThenToolsList(t *testing.T) {
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		methods = append(methods, request.Method)
		w.Header().Set("content-type", "application/json")
		switch request.Method {
		case "initialize":
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"test"}}}`))
		case "tools/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "" {
		t.Fatalf("unexpected probe error: %s", result.Error)
	}
	if len(methods) < 2 || methods[0] != "initialize" || methods[1] != "tools/list" {
		t.Fatalf("unexpected methods: %#v", methods)
	}
	if len(result.Initialize) == 0 || len(result.Tools) == 0 {
		t.Fatalf("expected initialize and tools responses: %#v", result)
	}
}

func TestDiscoverHTTPReportsJSONRPCError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("content-type", "application/json")
		if request.Method == "initialize" {
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"test"}}}`))
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32601,"message":"missing"}}`))
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "tools/list returned JSON-RPC error" {
		t.Fatalf("expected JSON-RPC error, got %#v", result)
	}
}

func TestDiscoverHTTPCombinesPaginatedTools(t *testing.T) {
	var cursors []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("content-type", "application/json")
		if request.Method == "initialize" {
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"test"}}}`))
			return
		}
		cursor, _ := request.Params["cursor"].(string)
		if request.Method == "tools/list" {
			cursors = append(cursors, cursor)
		}
		if cursor == "" {
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"first"}],"nextCursor":"page-2"}}`))
			return
		}
		w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"second"}]}}`))
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "" {
		t.Fatalf("unexpected probe error: %s", result.Error)
	}
	if result.ToolPages != 2 {
		t.Fatalf("expected two tool pages, got %#v", result)
	}
	if string(result.Tools) != `{"id":2,"jsonrpc":"2.0","result":{"tools":[{"name":"first"},{"name":"second"}]}}` {
		t.Fatalf("unexpected combined tools payload: %s", result.Tools)
	}
	if len(cursors) != 2 || cursors[0] != "" || cursors[1] != "page-2" {
		t.Fatalf("unexpected cursors: %#v", cursors)
	}
}

func TestDiscoverHTTPListsResourcesAndPrompts(t *testing.T) {
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		methods = append(methods, request.Method)
		w.Header().Set("content-type", "application/json")
		switch request.Method {
		case "initialize":
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"test"},"capabilities":{"resources":{},"prompts":{}}}}`))
		case "tools/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))
		case "resources/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":100,"result":{"resources":[{"uri":"file:///safe.md","name":"safe"}]}}`))
		case "prompts/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":100,"result":{"prompts":[{"name":"review"}]}}`))
		default:
			w.Write([]byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32601,"message":"not found"}}`))
		}
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "" {
		t.Fatalf("unexpected probe error: %s", result.Error)
	}
	if string(result.Resources) != `{"id":100,"jsonrpc":"2.0","result":{"resources":[{"name":"safe","uri":"file:///safe.md"}]}}` {
		t.Fatalf("unexpected resources response: %s", result.Resources)
	}
	if string(result.Prompts) != `{"id":100,"jsonrpc":"2.0","result":{"prompts":[{"name":"review"}]}}` {
		t.Fatalf("unexpected prompts response: %s", result.Prompts)
	}
	for _, expected := range []string{"initialize", "tools/list", "resources/list", "prompts/list"} {
		if !containsMethod(methods, expected) {
			t.Fatalf("expected method %s in %#v", expected, methods)
		}
	}
}

func TestDiscoverHTTPIgnoresOptionalListMethodErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("content-type", "application/json")
		switch request.Method {
		case "initialize":
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"test"}}}`))
		case "tools/list":
			w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`))
		default:
			w.Write([]byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32601,"message":"not found"}}`))
		}
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "" {
		t.Fatalf("optional list errors should not fail discovery: %#v", result)
	}
	if len(result.Resources) == 0 || len(result.Prompts) == 0 {
		t.Fatalf("expected optional error payloads to be retained: %#v", result)
	}
}

func TestDiscoverHTTPReportsMalformedJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`not json`))
	}))
	defer server.Close()

	result := DiscoverHTTP(context.Background(), server.URL)
	if result.Error != "" {
		t.Fatalf("non-json initialize response should be captured for review, got %#v", result)
	}
	if len(result.Initialize) == 0 {
		t.Fatalf("expected captured initialize payload")
	}
}

func containsMethod(methods []string, expected string) bool {
	for _, method := range methods {
		if method == expected {
			return true
		}
	}
	return false
}

func TestReadFrameRejectsOversizedContentLength(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("Content-Length: 1048577\r\n\r\n{}"))
	if _, err := readFrame(reader); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized frame error, got %v", err)
	}
}

func TestDiscoverStdioRequiresOnlyDiscoveryFrames(t *testing.T) {
	if os.Getenv("MCP_AUDIT_FAKE_STDIO") == "1" {
		runFakeStdioServer(t)
		return
	}
	result := discoverStdio(context.Background(), os.Args[0]+" -test.run TestDiscoverStdioRequiresOnlyDiscoveryFrames", 5*time.Second, []string{
		"PATH=" + os.Getenv("PATH"),
		"MCP_AUDIT_FAKE_STDIO=1",
	})
	if result.Error != "" {
		t.Fatalf("unexpected stdio probe error: %s", result.Error)
	}
	if len(result.Initialize) == 0 || len(result.Tools) == 0 {
		t.Fatalf("expected initialize and tools responses: %#v", result)
	}
}

func TestDiscoverStdioSendsInitializedNotification(t *testing.T) {
	if os.Getenv("MCP_AUDIT_FAKE_STDIO_REQUIRE_INITIALIZED") == "1" {
		runFakeStdioServerRequireInitialized(t)
		return
	}
	result := discoverStdio(context.Background(), os.Args[0]+" -test.run TestDiscoverStdioSendsInitializedNotification", 5*time.Second, []string{
		"PATH=" + os.Getenv("PATH"),
		"MCP_AUDIT_FAKE_STDIO_REQUIRE_INITIALIZED=1",
	})
	if result.Error != "" {
		t.Fatalf("unexpected stdio probe error: %s", result.Error)
	}
}

func runFakeStdioServer(t *testing.T) {
	t.Helper()
	reader := bufio.NewReader(os.Stdin)
	for {
		payload, err := readFrame(reader)
		if err != nil {
			return
		}
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.Unmarshal(payload, &request); err != nil {
			t.Fatal(err)
		}
		if request.Method == "notifications/initialized" {
			continue
		}
		var response string
		switch request.Method {
		case "initialize":
			response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"result":{"serverInfo":{"name":"fake"}}}`
		case "tools/list":
			response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"result":{"tools":[]}}`
		default:
			response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32601,"message":"not found"}}`
		}
		if err := writeFrame(os.Stdout, []byte(response)); err != nil {
			t.Fatal(err)
		}
	}
}

func runFakeStdioServerRequireInitialized(t *testing.T) {
	t.Helper()
	reader := bufio.NewReader(os.Stdin)
	initialized := false
	for {
		payload, err := readFrame(reader)
		if err != nil {
			return
		}
		var request struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.Unmarshal(payload, &request); err != nil {
			t.Fatal(err)
		}
		if request.Method == "notifications/initialized" {
			initialized = true
			continue
		}
		var response string
		switch request.Method {
		case "initialize":
			response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"result":{"serverInfo":{"name":"fake"}}}`
		case "tools/list":
			if !initialized {
				response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32002,"message":"not initialized"}}`
			} else {
				response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"result":{"tools":[]}}`
			}
		default:
			response = `{"jsonrpc":"2.0","id":` + strconv.Itoa(request.ID) + `,"error":{"code":-32601,"message":"not found"}}`
		}
		if err := writeFrame(os.Stdout, []byte(response)); err != nil {
			t.Fatal(err)
		}
	}
}
