package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Result struct {
	URL       string          `json:"url,omitempty"`
	Mode      string          `json:"mode"`
	Reachable bool            `json:"reachable"`
	Status    string          `json:"status,omitempty"`
	Response  json.RawMessage `json:"response,omitempty"`
	Error     string          `json:"error,omitempty"`
}

func DiscoverHTTP(ctx context.Context, url string) Result {
	result := Result{URL: url, Mode: "http-discovery"}
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	request.Header.Set("content-type", "application/json")
	client := http.Client{Timeout: 10 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	result.Reachable = true
	result.Status = response.Status
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if json.Valid(body) {
		result.Response = json.RawMessage(body)
		return result
	}
	result.Response = json.RawMessage(fmt.Sprintf("%q", string(body)))
	return result
}
