package providers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const pngB64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

func imgMsg() ChatMessage {
	return ChatMessage{Role: "user", Content: "Caption A\nCaption B", Parts: []ContentPart{
		{Type: "text", Text: "Caption A"},
		{Type: "image_url", ImageURL: &ImageURL{URL: "data:image/png;base64," + pngB64, Detail: "high"}},
		{Type: "text", Text: "Caption B"},
		{Type: "image_url", ImageURL: &ImageURL{URL: "https://example.com/b.jpg"}},
	}}
}

func TestChatMessageMarshal_TextUnchanged(t *testing.T) {
	cases := map[string]ChatMessage{
		`{"role":"user","content":"hi"}`: {Role: "user", Content: "hi"},
		`{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]}`: {
			Role: "assistant", ToolCalls: []ToolCall{{ID: "c1", Type: "function", Function: ToolCallFunction{Name: "f", Arguments: "{}"}}}},
		`{"role":"tool","content":"ok","tool_call_id":"c1"}`: {Role: "tool", Content: "ok", ToolCallID: "c1"},
	}
	for want, m := range cases {
		b, err := json.Marshal(m)
		if err != nil || string(b) != want {
			t.Fatalf("got %s (%v), want %s", b, err, want)
		}
		pb, _ := json.Marshal(&m) // pointer form marshals identically
		if string(pb) != want {
			t.Fatalf("pointer: got %s want %s", pb, want)
		}
	}
}

func TestChatMessageMarshal_PartsInOrder(t *testing.T) {
	b, err := json.Marshal(imgMsg())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"role":"user","content":[{"type":"text","text":"Caption A"},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pngB64 + `","detail":"high"}},` +
		`{"type":"text","text":"Caption B"},{"type":"image_url","image_url":{"url":"https://example.com/b.jpg"}}]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	// the OpenAI-compatible wire request carries the parts unchanged
	wb, _ := json.Marshal(buildWireReq(&ChatRequest{Model: "m", Messages: []ChatMessage{imgMsg()}}, false))
	if !strings.Contains(string(wb), `"messages":[`+want+`]`) {
		t.Fatalf("wire request lost the parts: %s", wb)
	}
}

func TestChatMessageUnmarshal_ResponseStillString(t *testing.T) {
	var m ChatMessage
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":"hello"}`), &m); err != nil || m.Content != "hello" || m.Parts != nil {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestAnthropicTranslate_ImagesInOrder(t *testing.T) {
	req := &ChatRequest{Model: "claude-sonnet-5-5", Messages: []ChatMessage{{Role: "system", Content: "Review."}, imgMsg()}}
	body, err := buildAnthropicBody(req, false)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		System   string `json:"system"`
		Messages []struct {
			Role    string            `json:"role"`
			Content []json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.System != "Review." || len(got.Messages) != 1 || got.Messages[0].Role != "user" {
		t.Fatalf("%s", body)
	}
	want := []string{
		`{"type":"text","text":"Caption A"}`,
		`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + pngB64 + `"}}`,
		`{"type":"text","text":"Caption B"}`,
		`{"type":"image","source":{"type":"url","url":"https://example.com/b.jpg"}}`,
	}
	if len(got.Messages[0].Content) != len(want) {
		t.Fatalf("blocks: %s", body)
	}
	for i, w := range want {
		if string(got.Messages[0].Content[i]) != w {
			t.Errorf("block %d: got %s want %s", i, got.Messages[0].Content[i], w)
		}
	}
}

func TestAnthropicTranslate_ImageAfterToolResult(t *testing.T) {
	req := &ChatRequest{Model: "m", Messages: []ChatMessage{
		{Role: "user", Content: "look"},
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "t1", Type: "function", Function: ToolCallFunction{Name: "fetch", Arguments: "{}"}}}},
		{Role: "tool", ToolCallID: "t1", Content: "fetched"},
		{Role: "user", Content: "here", Parts: []ContentPart{
			{Type: "image_url", ImageURL: &ImageURL{URL: "data:image/jpg;base64,QUJD"}},
			{Type: "text", Text: "here"},
		}},
	}}
	body, err := buildAnthropicBody(req, false)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	// tool_result first, then the image (image/jpg normalised to image/jpeg), then text, in ONE user message
	want := `{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"fetched"},` +
		`{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"QUJD"}},{"type":"text","text":"here"}]}`
	if !strings.Contains(s, want) {
		t.Fatalf("got %s", s)
	}
}

func TestAnthropicTranslate_ImageErrors(t *testing.T) {
	for url, code := range map[string]string{
		"data:image/svg+xml;base64,PHN2Zz4=": "unsupported_image_type",
		"data:image/bmp;base64,Qk0=":         "unsupported_image_type",
		"data:image/png,notbase64":           "invalid_image",
		"data:image/png;base64,":             "invalid_image",
	} {
		_, err := buildAnthropicBody(&ChatRequest{Model: "m", Messages: []ChatMessage{{Role: "user", Parts: []ContentPart{
			{Type: "image_url", ImageURL: &ImageURL{URL: url}}}}}}, false)
		pe, ok := err.(*ProviderError)
		if !ok || pe.Class != ErrorClassBadRequest || pe.HTTP != 400 || pe.Code != code {
			t.Errorf("%s: got %v, want bad_request %s", url, err, code)
		}
	}
}

func TestAnthropicTranslate_TextRequestUnchanged(t *testing.T) {
	// The golden round-trip (request_roundtrip.golden.json) covers text + tools;
	// a plain user string is still a single text block.
	body, err := buildAnthropicBody(&ChatRequest{Model: "m", Messages: []ChatMessage{{Role: "user", Content: "hi"}}}, false)
	if err != nil || !strings.Contains(string(body), `"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]`) {
		t.Fatalf("%s %v", body, err)
	}
}

func TestGoogleBuildReq_PassesImageParts(t *testing.T) {
	w := googleBuildReq(&ChatRequest{Model: "gemini-2.5-flash", Messages: []ChatMessage{{Role: "user", Content: "plain"}, imgMsg()}}, false)
	b, _ := json.Marshal(w)
	s := string(b)
	if !strings.Contains(s, `{"role":"user","content":"plain"}`) ||
		!strings.Contains(s, `"content":[{"type":"text","text":"Caption A"},{"type":"image_url","image_url":{"url":"data:image/png;base64,`) ||
		!strings.Contains(s, `{"type":"image_url","image_url":{"url":"https://example.com/b.jpg"}}]`) {
		t.Fatalf("got %s", s)
	}
}

// Mesh API is the production path for Claude (anthropic/claude-sonnet-5.5):
// every request path must deliver the image parts byte-for-byte as OpenAI
// content parts: Complete, Stream, and Stream's retry without stream_options.
func TestMeshAPI_ImagePartsIntactOnEveryPath(t *testing.T) {
	want := `[{"type":"text","text":"Caption A"},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,` + pngB64 + `","detail":"high"}},` +
		`{"type":"text","text":"Caption B"},{"type":"image_url","image_url":{"url":"https://example.com/b.jpg"}}]`
	req := func() *ChatRequest {
		return &ChatRequest{Model: "anthropic/claude-sonnet-5.5", Messages: []ChatMessage{{Role: "system", Content: "Review."}, imgMsg()}}
	}
	// raws records each upstream body verbatim (meshServer decodes into a map).
	check := func(t *testing.T, label string, body []byte) {
		t.Helper()
		var b struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if b.Model != "anthropic/claude-sonnet-5.5" || len(b.Messages) != 2 ||
			string(b.Messages[0].Content) != `"Review."` || string(b.Messages[1].Content) != want {
			t.Fatalf("%s: upstream body\n%s\nwant user content %s", label, body, want)
		}
	}
	var raws [][]byte
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		raws = append(raws, b)
		n := len(raws)
		mu.Unlock()
		if r.Header.Get("Accept") != "text/event-stream" {
			w.Write(meshFixture(t, "chat.json"))
			return
		}
		if n == 2 { // first stream attempt: reject stream_options to force the retry path
			w.WriteHeader(400)
			w.Write(meshFixture(t, "error_400_stream_options.json"))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write(meshFixture(t, "stream.sse"))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("MESHAPI_BASE_URL", srv.URL+"/v1")

	p := meshProvider(t)
	if _, err := p.Complete(context.Background(), req(), "rsk_x"); err != nil {
		t.Fatal(err)
	}
	ch, err := p.Stream(context.Background(), req(), "rsk_x")
	if err != nil {
		t.Fatal(err)
	}
	if c := meshDrain(t, ch); len(c) == 0 || !c[len(c)-1].Done {
		t.Fatal("stream incomplete")
	}
	if len(raws) != 3 {
		t.Fatalf("want 3 upstream calls (complete, stream, stream retry), got %d", len(raws))
	}
	for i, label := range []string{"complete", "stream", "stream retry without stream_options"} {
		check(t, label, raws[i])
	}
	if strings.Contains(string(raws[2]), "stream_options") {
		t.Fatal("retry still sent stream_options")
	}
}
