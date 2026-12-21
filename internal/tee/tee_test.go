package tee

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
)

func testService(t *testing.T) *Service {
	t.Helper()
	t.Setenv("TEE_ALLOW_MOCK", "1")
	s, err := New(true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestReportDataDerivation(t *testing.T) {
	pub := ed25519.PublicKey(bytes.Repeat([]byte{0x42}, ed25519.PublicKeySize))
	nonce := []byte("nonce")
	got := DeriveReportData(pub, nonce)
	repeat := DeriveReportData(pub, nonce)
	if !bytes.Equal(got[:], repeat[:]) {
		t.Fatal("report data is not deterministic")
	}
	other := DeriveReportData(pub, []byte("other"))
	if bytes.Equal(got[:], other[:]) {
		t.Fatal("nonce is not bound")
	}
}

func TestCanonicalSigningAndTamperFailure(t *testing.T) {
	s := testService(t)
	r := Receipt{ReceiptID: "rcpt_test", Timestamp: 1, UpstreamHost: "api.openai.com", UpstreamPath: "/v1/responses", EnclavePubkey: ""}
	r.EnclavePubkey = base64.StdEncoding.EncodeToString(s.public)
	r = s.Finalize(r)
	if !r.Verify() {
		t.Fatal("signed receipt did not verify")
	}
	r.RequestedModel = "tampered"
	if r.Verify() {
		t.Fatal("tampered receipt verified")
	}
}

func TestReceiptRedactsCredentialsAndIdentifiers(t *testing.T) {
	s := testService(t)
	r := s.Finalize(Receipt{ReceiptID: "rcpt_redact", Timestamp: 1, UserNonce: "nonce", UpstreamHost: "api.openai.com", UpstreamPath: "/v1/responses", RequestedModel: "gpt-test", EnclavePubkey: base64.StdEncoding.EncodeToString(s.public)})
	canonical := string(r.canonical())
	for _, forbidden := range []string{"Authorization", "Cookie", "Set-Cookie", "openai-organization", "x-request-id", "oauth", "account"} {
		if strings.Contains(strings.ToLower(canonical), strings.ToLower(forbidden)) {
			t.Fatalf("receipt contains forbidden field %q", forbidden)
		}
	}
}

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStreamingBodyHashPreservesRawBytes(t *testing.T) {
	s := testService(t)
	s.Begin("rcpt_stream")
	// The production transport requires a real certificate. This test exercises the zero-mutation body wrapper directly.
	var digest []byte
	body := &receiptBody{ReadCloser: io.NopCloser(strings.NewReader("data: {\"model\":\"gpt-test\"}\n\n")), hasher: sha256.New(), parser: &modelParser{}, finalize: func(_ string, b []byte) { digest = append([]byte(nil), b...) }}
	out, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	_ = body.Close()
	want := sha256.Sum256(out)
	if !bytes.Equal(out, []byte("data: {\"model\":\"gpt-test\"}\n\n")) || !bytes.Equal(digest, want[:]) {
		t.Fatalf("body mutated: %q", out)
	}
}

func TestHostAllowlistRejectsNonOpenAI(t *testing.T) {
	s := testService(t)
	s.Begin("rcpt_host")
	called := false
	rt := s.Decorator()(testRoundTripper(func(*http.Request) (*http.Response, error) { called = true; return nil, nil }))
	req, _ := http.NewRequest(http.MethodPost, "https://evil.example/v1/responses", strings.NewReader(`{"model":"gpt-test"}`))
	req = req.WithContext(WithRequest(req.Context(), "rcpt_host", ""))
	if _, err := rt.RoundTrip(req); err == nil || called {
		t.Fatal("non-OpenAI host was accepted")
	}
}

func TestAttestedTransportRejectsModelSwitch(t *testing.T) {
	s := testService(t)
	s.Begin("rcpt_model")
	called := false
	rt := s.Decorator()(testRoundTripper(func(*http.Request) (*http.Response, error) { called = true; return nil, nil }))
	req, _ := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(`{"model":"gpt-other"}`))
	ctx := WithRequestedModel(WithRequest(req.Context(), "rcpt_model", ""), "gpt-requested")
	if _, err := rt.RoundTrip(req.WithContext(ctx)); err == nil || called {
		t.Fatal("model switch was accepted")
	}
}

func TestReceiptStoreTTLAndConcurrency(t *testing.T) {
	s := NewStore(2, time.Hour)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.Begin("pending")
	if _, _, pending := s.Get("pending"); !pending {
		t.Fatal("missing pending state")
	}
	s.Put(Receipt{ReceiptID: "a", Timestamp: time.Now().Unix()})
	s.Put(Receipt{ReceiptID: "b", Timestamp: time.Now().Unix()})
	s.Put(Receipt{ReceiptID: "c", Timestamp: time.Now().Unix()})
	if _, ok, _ := s.Get("a"); ok {
		t.Fatal("ring did not evict oldest receipt")
	}
	s.Put(Receipt{ReceiptID: "ttl", Timestamp: now.Unix()})
	now = now.Add(2 * time.Hour)
	if _, ok, _ := s.Get("ttl"); ok {
		t.Fatal("expired receipt was retained")
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "x" + string(rune(i))
			s.Begin(id)
			s.Put(Receipt{ReceiptID: id, Timestamp: time.Now().Unix()})
			_, _, _ = s.Get(id)
		}(i)
	}
	wg.Wait()
}
