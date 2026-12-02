package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zer0-router/zer0/internal/auth"
	"github.com/zer0-router/zer0/internal/catalog"
	"github.com/zer0-router/zer0/internal/keys"
	"github.com/zer0-router/zer0/internal/providers"
	"github.com/zer0-router/zer0/internal/routing"
	"github.com/zer0-router/zer0/internal/testutil/mockprovider"
)

const testPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

// ---- parsing ----

func TestParseContent(t *testing.T) {
	// string and text-only arrays flatten exactly as before, with no parts
	for raw, want := range map[string]string{
		`"hello"`: "hello",
		`null`:    "",
		`[{"type":"text","text":"a"},{"type":"text","text":"b"}]`: "a\nb",
	} {
		got, parts, err := parseContent(json.RawMessage(raw))
		if err != nil || got != want || parts != nil {
			t.Fatalf("%s: %q %v %v", raw, got, parts, err)
		}
	}
	// text + images keep their order; text is still joined for Content
	raw := `[{"type":"text","text":"Caption 1"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + testPNG + `"}},` +
		`{"type":"text","text":""},{"type":"text","text":"Caption 2"},{"type":"image_url","image_url":{"url":" https://example.com/x.webp ","detail":"low"}}]`
	text, parts, err := parseContent(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if text != "Caption 1\n\nCaption 2" {
		t.Fatalf("text %q", text)
	}
	want := []providers.ContentPart{
		{Type: "text", Text: "Caption 1"},
		{Type: "image_url", ImageURL: &providers.ImageURL{URL: "data:image/png;base64," + testPNG}},
		{Type: "text", Text: "Caption 2"}, // empty text parts are dropped from Parts
		{Type: "image_url", ImageURL: &providers.ImageURL{URL: "https://example.com/x.webp", Detail: "low"}},
	}
	if mustString(parts) != mustString(want) {
		t.Fatalf("parts\n got %s\nwant %s", mustString(parts), mustString(want))
	}
	// image-only content
	if text, parts, err := parseContent(json.RawMessage(`[{"type":"image_url","image_url":{"url":"http://h/a.gif"}}]`)); err != nil || text != "" || len(parts) != 1 {
		t.Fatalf("%q %v %v", text, parts, err)
	}
	// rejects
	for raw, wantErr := range map[string]error{
		`[{"type":"image_url","image_url":{"url":"ftp://h/a.png"}}]`:            errInvalidImage,
		`[{"type":"image_url","image_url":{"url":"data:image/;base64,QUJD"}}]`:  errInvalidImage,
		`[{"type":"image_url","image_url":{"url":"data:image/png;base64,"}}]`:   errInvalidImage,
		`[{"type":"image_url","image_url":{"url":"/relative.png"}}]`:            errInvalidImage,
		`[{"type":"file","file":{"file_id":"f"}}]`:                              errUnsupportedContent,
		`[{"type":"input_audio","input_audio":{"data":"QUJD","format":"wav"}}]`: errUnsupportedContent,
	} {
		if _, _, err := parseContent(json.RawMessage(raw)); err != wantErr {
			t.Errorf("%s: got %v want %v", raw, err, wantErr)
		}
	}
}

// ---- end to end through the real adapters against the mock provider ----

type oneModel struct{ e catalog.Entry }

func (o oneModel) Resolve(ctx context.Context, org, req string) ([]catalog.Entry, error) {
	if req != o.e.Canonical {
		return nil, nil
	}
	return []catalog.Entry{o.e}, nil
}

// mockRig serves the handler with one real provider adapter whose base URL
// points at a mockprovider server; the provider key is the mock behaviour key.
func mockRig(t *testing.T, provider, model, key string) *httptest.Server {
	t.Helper()
	ex := routing.NewExecutor(routing.Config{States: &memStates{}, MaxAttempts: 4, AttemptTimeout: 5 * time.Second})
	h := NewInferenceHandler(InferenceConfig{
		Resolver:         oneModel{catalog.Entry{Canonical: model, Provider: provider, ProviderModelID: model, Kind: "chat"}},
		Priority:         stubOrder{provider},
		Keys:             stubKeys{provider: {pkey("k1", key)}},
		Executor:         ex,
		FirstByteTimeout: 2 * time.Second,
		Decrypt:          func(k *keys.ProviderKey) (string, error) { return string(k.Ciphertext), nil },
	})
	srv := httptest.NewServer(auth.ServiceTokenMiddleware(verifier{})(http.HandlerFunc(h.ChatCompletions)))
	t.Cleanup(srv.Close)
	return srv
}

func postJSON(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest("POST", url, strings.NewReader(string(b)))
	req.Header.Set("Authorization", "Bearer r0-sk-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

type J = map[string]any

func visionTools() []any {
	return []any{J{"type": "function", "function": J{"name": "get_weather", "description": "Weather",
		"parameters": J{"type": "object", "properties": J{"city": J{"type": "string"}}, "required": []string{"city"}}}}}
}

func visionUser() J {
	return J{"role": "user", "content": []any{
		J{"type": "text", "text": "Caption: storefront " + mockprovider.ScenarioMarker("single")},
		J{"type": "image_url", "image_url": J{"url": "data:image/png;base64," + testPNG}},
		J{"type": "text", "text": "Caption: remote"},
		J{"type": "image_url", "image_url": J{"url": "https://example.com/shot.jpg"}},
	}}
}

// lastMockBody returns the last request body the mock received.
func lastMockBody(t *testing.T, m *mockprovider.Server) []byte {
	t.Helper()
	calls := m.Calls()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Path == "/chat/completions" {
			return calls[i].Body
		}
	}
	t.Fatal("mock received no chat request")
	return nil
}

// The hero app's flow: captioned base64 images + auto tool calling via Claude.
func TestInference_ImagesAnthropicToolLoop(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.Anthropic})
	t.Cleanup(mock.Close)
	t.Setenv("ANTHROPIC_BASE_URL", mock.BaseURL())
	srv := mockRig(t, "anthropic", "claude-sonnet-5-5", "mock-ok-anth")

	for _, stream := range []bool{false, true} {
		msgs := []any{J{"role": "system", "content": "You review images."}, visionUser()}
		req := J{"model": "claude-sonnet-5-5", "messages": msgs, "tools": visionTools(), "tool_choice": "auto", "stream": stream}

		// round 1: the model calls the tool
		resp := postJSON(t, srv.URL, req)
		var toolCalls []any
		if stream {
			events, done := readSSE(t, resp)
			if !done || resp.StatusCode != 200 {
				t.Fatalf("stream round 1: %d done=%v", resp.StatusCode, done)
			}
			for _, ev := range events {
				if ch, _ := ev["choices"].([]any); len(ch) > 0 {
					if tc, ok := ch[0].(J)["delta"].(J)["tool_calls"].([]any); ok {
						toolCalls = append(toolCalls, tc...)
					}
				}
			}
		} else {
			m := decode(t, resp)
			if resp.StatusCode != 200 {
				t.Fatalf("round 1: %d %v", resp.StatusCode, m)
			}
			msg := m["choices"].([]any)[0].(J)["message"].(J)
			toolCalls, _ = msg["tool_calls"].([]any)
		}
		if len(toolCalls) == 0 {
			t.Fatalf("stream=%v: no tool call in round 1", stream)
		}

		// the Anthropic request carries the images as image blocks, in order
		var sent struct {
			Messages []struct {
				Role    string            `json:"role"`
				Content []json.RawMessage `json:"content"`
			} `json:"messages"`
			ToolChoice J `json:"tool_choice"`
		}
		if err := json.Unmarshal(lastMockBody(t, mock), &sent); err != nil {
			t.Fatal(err)
		}
		wantBlocks := []string{
			`{"type":"text","text":"Caption: storefront [scenario:single]"}`,
			`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + testPNG + `"}}`,
			`{"type":"text","text":"Caption: remote"}`,
			`{"type":"image","source":{"type":"url","url":"https://example.com/shot.jpg"}}`,
		}
		if len(sent.Messages) != 1 || len(sent.Messages[0].Content) != len(wantBlocks) || sent.ToolChoice["type"] != "auto" {
			t.Fatalf("anthropic body: %s", lastMockBody(t, mock))
		}
		for i, w := range wantBlocks {
			if string(sent.Messages[0].Content[i]) != w {
				t.Fatalf("block %d: got %s want %s", i, sent.Messages[0].Content[i], w)
			}
		}

		// round 2: send the tool result back (images still in history), get the answer
		tc := toolCalls[0].(J)
		fn := tc["function"].(J)
		msgs = append(msgs,
			J{"role": "assistant", "content": nil, "tool_calls": []any{J{"id": tc["id"], "type": "function",
				"function": J{"name": fn["name"], "arguments": fn["arguments"]}}}},
			J{"role": "tool", "tool_call_id": tc["id"], "content": "18C sunny"})
		req["messages"], req["stream"] = msgs, false
		m := decode(t, postJSON(t, srv.URL, req))
		msg := m["choices"].([]any)[0].(J)["message"].(J)
		if msg["content"] != mockprovider.ToolFinalText {
			t.Fatalf("stream=%v round 2: %v", stream, m)
		}
	}
}

// OpenAI-compatible providers get the content parts unchanged.
func TestInference_ImagesPassThroughOpenAICompatible(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.Groq})
	t.Cleanup(mock.Close)
	t.Setenv("GROQ_BASE_URL", mock.BaseURL())
	srv := mockRig(t, "groq", "llama-4-scout", "mock-ok-groq")

	user := visionUser()
	m := decode(t, postJSON(t, srv.URL, J{"model": "llama-4-scout", "messages": []any{user}}))
	if m["choices"].([]any)[0].(J)["message"].(J)["content"] != mockprovider.ReplyText {
		t.Fatalf("%v", m)
	}
	var sent struct {
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	_ = json.Unmarshal(lastMockBody(t, mock), &sent)
	var got, want any
	_ = json.Unmarshal([]byte(mustString(user["content"])), &want)
	if len(sent.Messages) != 1 || json.Unmarshal(sent.Messages[0].Content, &got) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("upstream content changed:\n got %s\nwant %s", lastMockBody(t, mock), mustString(user["content"]))
	}

	// text requests keep their exact wire format (string content)
	_ = decode(t, postJSON(t, srv.URL, J{"model": "llama-4-scout", "messages": []any{
		J{"role": "user", "content": []any{J{"type": "text", "text": "a"}, J{"type": "text", "text": "b"}}}}}))
	if !strings.Contains(string(lastMockBody(t, mock)), `"messages":[{"role":"user","content":"a\nb"}]`) {
		t.Fatalf("text wire changed: %s", lastMockBody(t, mock))
	}
}

// An image Anthropic cannot take is a clear 400 and is never sent upstream.
func TestInference_ImagesAnthropicUnsupportedType(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.Anthropic})
	t.Cleanup(mock.Close)
	t.Setenv("ANTHROPIC_BASE_URL", mock.BaseURL())
	srv := mockRig(t, "anthropic", "claude-sonnet-5-5", "mock-ok-anth")
	resp := postJSON(t, srv.URL, J{"model": "claude-sonnet-5-5", "messages": []any{J{"role": "user", "content": []any{
		J{"type": "image_url", "image_url": J{"url": "data:image/svg+xml;base64,PHN2Zz4="}}}}}})
	m := decode(t, resp)
	e := m["error"].(J)
	if resp.StatusCode != 400 || e["code"] != "upstream_rejected_request" || !strings.Contains(e["message"].(string), "image/svg+xml") {
		t.Fatalf("%d %v", resp.StatusCode, m)
	}
	if mock.TotalChatCalls() != 0 {
		t.Fatalf("request reached the provider")
	}
}

func TestInference_BodyLimit(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.Anthropic})
	t.Cleanup(mock.Close)
	t.Setenv("ANTHROPIC_BASE_URL", mock.BaseURL())
	srv := mockRig(t, "anthropic", "claude-sonnet-5-5", "mock-ok-anth")

	img := func(n int) J {
		return J{"model": "claude-sonnet-5-5", "messages": []any{J{"role": "user", "content": []any{
			J{"type": "text", "text": "caption"},
			J{"type": "image_url", "image_url": J{"url": "data:image/png;base64," + strings.Repeat("A", n)}}}}}}
	}
	// a ~10 MB image (base64) is accepted and forwarded
	if resp := postJSON(t, srv.URL, img(10<<20)); resp.StatusCode != 200 {
		t.Fatalf("10 MB image: %d %v", resp.StatusCode, decode(t, resp))
	} else {
		resp.Body.Close()
	}
	// over the cap: 413, nothing forwarded
	before := mock.TotalChatCalls()
	resp := postJSON(t, srv.URL, img(maxRequestBody))
	m := decode(t, resp)
	if resp.StatusCode != 413 || m["error"].(J)["code"] != "request_too_large" || mock.TotalChatCalls() != before {
		t.Fatalf("%d %v", resp.StatusCode, m)
	}
}

// toolCallsOf reads the tool calls of a non-stream or streamed response.
func toolCallsOf(t *testing.T, resp *http.Response, stream bool) []any {
	t.Helper()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %v", resp.StatusCode, decode(t, resp))
	}
	var out []any
	if stream {
		events, done := readSSE(t, resp)
		if !done {
			t.Fatal("stream not done")
		}
		// accumulate deltas by index: id/name arrive first, arguments in fragments
		byIdx := map[float64]J{}
		var order []float64
		for _, ev := range events {
			ch, _ := ev["choices"].([]any)
			if len(ch) == 0 {
				continue
			}
			tcs, _ := ch[0].(J)["delta"].(J)["tool_calls"].([]any)
			for _, x := range tcs {
				d := x.(J)
				i, _ := d["index"].(float64)
				acc, seen := byIdx[i]
				if !seen {
					acc = J{"function": J{"name": "", "arguments": ""}}
					byIdx[i] = acc
					order = append(order, i)
				}
				if id, ok := d["id"].(string); ok && id != "" {
					acc["id"] = id
				}
				if fn, ok := d["function"].(J); ok {
					af := acc["function"].(J)
					if n, _ := fn["name"].(string); n != "" {
						af["name"] = n
					}
					a, _ := fn["arguments"].(string)
					af["arguments"] = af["arguments"].(string) + a
				}
			}
		}
		for _, i := range order {
			out = append(out, byIdx[i])
		}
		return out
	}
	m := decode(t, resp)
	out, _ = m["choices"].([]any)[0].(J)["message"].(J)["tool_calls"].([]any)
	return out
}

// The production path: in prod, Claude is served by Mesh API
// (claude-sonnet-5-5 -> anthropic/claude-sonnet-5.5), so the hero flow's image
// parts must reach Mesh unchanged as OpenAI content parts, on both rounds of
// the auto tool loop, streaming and not.
func TestInference_ImagesMeshAPIToolLoop(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.MeshAPI})
	t.Cleanup(mock.Close)
	t.Setenv("MESHAPI_BASE_URL", mock.BaseURL())
	ex := routing.NewExecutor(routing.Config{States: &memStates{}, MaxAttempts: 4, AttemptTimeout: 5 * time.Second})
	h := NewInferenceHandler(InferenceConfig{
		Resolver: oneModel{catalog.Entry{Canonical: "claude-sonnet-5-5", Provider: "meshapi",
			ProviderModelID: "anthropic/claude-sonnet-5.5", Kind: "chat"}},
		Priority: stubOrder{"meshapi"},
		Keys:     stubKeys{"meshapi": {pkey("k1", "rsk_mock-ok-mesh")}},
		Executor: ex, FirstByteTimeout: 2 * time.Second,
		Decrypt: func(k *keys.ProviderKey) (string, error) { return string(k.Ciphertext), nil },
	})
	srv := httptest.NewServer(auth.ServiceTokenMiddleware(verifier{})(http.HandlerFunc(h.ChatCompletions)))
	t.Cleanup(srv.Close)

	user := visionUser()
	var wantUser any
	_ = json.Unmarshal([]byte(mustString(user["content"])), &wantUser)
	wantDataURL := `"url":"data:image/png;base64,` + testPNG + `"` // byte-for-byte, no re-encoding

	// upstreamUser checks the last Mesh request and returns its message count.
	upstreamUser := func(label string) int {
		t.Helper()
		raw := lastMockBody(t, mock)
		var b struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		var got any
		if b.Model != "anthropic/claude-sonnet-5.5" || len(b.Messages) < 2 || b.Messages[1].Role != "user" ||
			json.Unmarshal(b.Messages[1].Content, &got) != nil || !reflect.DeepEqual(got, wantUser) ||
			!strings.Contains(string(raw), wantDataURL) {
			t.Fatalf("%s: Mesh request lost or changed the image parts:\n%s", label, raw)
		}
		return len(b.Messages)
	}

	for _, stream := range []bool{false, true} {
		msgs := []any{J{"role": "system", "content": "You review images."}, user}
		req := J{"model": "claude-sonnet-5-5", "messages": msgs, "tools": visionTools(), "tool_choice": "auto", "stream": stream}
		calls := toolCallsOf(t, postJSON(t, srv.URL, req), stream)
		if len(calls) == 0 {
			t.Fatalf("stream=%v: no tool call", stream)
		}
		upstreamUser("round 1")

		tc := calls[0].(J)
		fn := tc["function"].(J)
		msgs = append(msgs,
			J{"role": "assistant", "content": nil, "tool_calls": []any{J{"id": tc["id"], "type": "function",
				"function": J{"name": fn["name"], "arguments": fn["arguments"]}}}},
			J{"role": "tool", "tool_call_id": tc["id"], "content": "18C sunny"})
		req["messages"] = msgs
		resp := postJSON(t, srv.URL, req)
		if stream {
			events, done := readSSE(t, resp)
			text := ""
			for _, ev := range events {
				if ch, _ := ev["choices"].([]any); len(ch) > 0 {
					if c, ok := ch[0].(J)["delta"].(J)["content"].(string); ok {
						text += c
					}
				}
			}
			if !done || text != mockprovider.ToolFinalText {
				t.Fatalf("stream round 2: %d %q", resp.StatusCode, text)
			}
		} else if m := decode(t, resp); m["choices"].([]any)[0].(J)["message"].(J)["content"] != mockprovider.ToolFinalText {
			t.Fatalf("round 2: %v", m)
		}
		if n := upstreamUser("round 2"); n != 4 {
			t.Fatalf("round 2 sent %d messages, want 4", n)
		}
	}
}

// The OpenAI-format mocks reject malformed image parts, so the pass-through
// tests above would fail if router0 mangled them.
func TestMockRejectsBadImageParts(t *testing.T) {
	mock := mockprovider.New(mockprovider.Options{Flavour: mockprovider.MeshAPI})
	t.Cleanup(mock.Close)
	for _, content := range []string{
		`[{"type":"image_url","image_url":{"url":"not-a-url"}}]`,
		`[{"type":"image_url"}]`,
		`[{"type":"input_audio","input_audio":{}}]`,
	} {
		body := `{"model":"m","messages":[{"role":"user","content":` + content + `}]}`
		req, _ := http.NewRequest("POST", mock.BaseURL()+"/chat/completions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer rsk_mock-ok-mesh")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("%s: mock accepted it (%d)", content, resp.StatusCode)
		}
	}
}
