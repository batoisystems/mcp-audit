package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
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
	if len(methods) != 2 || methods[0] != "initialize" || methods[1] != "tools/list" {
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
