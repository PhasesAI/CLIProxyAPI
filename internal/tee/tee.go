package tee

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/google/go-sev-guest/abi"
	sevclient "github.com/google/go-sev-guest/client"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

const (
	ReportSize        = abi.ReportSize
	MaxNonceBytes     = 64
	ReceiptTTL        = 30 * time.Minute
	MaxReceipts       = 10000
	receiptContextKey = "cliproxy.tee.receipt"
	nonceContextKey   = "cliproxy.tee.nonce"
	modelContextKey   = "cliproxy.tee.requested-model"
)

var OfficialHosts = map[string]struct{}{"api.openai.com": {}, "chatgpt.com": {}}

type QuoteProvider interface {
	IsSupported() bool
	GetRawQuote([64]byte) ([]uint8, error)
}

type mockQuoteProvider struct{}

func (mockQuoteProvider) IsSupported() bool { return true }
func (mockQuoteProvider) GetRawQuote(data [64]byte) ([]uint8, error) {
	out := make([]byte, abi.ReportSize)
	for i := range data {
		out[0x50+i] = data[i]
	}
	return out, nil
}

type Attestation struct {
	Platform       string `json:"platform"`
	Product        string `json:"product"`
	ExpectedPolicy uint64 `json:"expected_policy"`
	VMPL           int    `json:"vmpl"`
	Ed25519Pubkey  string `json:"ed25519_pubkey"`
	NonceHex       string `json:"nonce_hex"`
	ReportDataHex  string `json:"report_data_hex"`
	ReportB64      string `json:"report_b64"`
	CertTableB64   string `json:"cert_table_b64"`
}

type Receipt struct {
	ReceiptID             string `json:"receipt_id"`
	Timestamp             int64  `json:"timestamp"`
	UserNonce             string `json:"user_nonce,omitempty"`
	UpstreamHost          string `json:"upstream_host"`
	UpstreamPath          string `json:"upstream_path"`
	UpstreamCertSHA256    string `json:"upstream_cert_sha256"`
	RequestedModel        string `json:"requested_model"`
	UpstreamReportedModel string `json:"upstream_reported_model"`
	RequestBodySHA256     string `json:"request_body_sha256"`
	ResponseBodySHA256    string `json:"response_body_sha256"`
	Streaming             bool   `json:"streaming"`
	EnclavePubkey         string `json:"enclave_pubkey"`
	Signature             string `json:"signature"`
}

func (r Receipt) canonical() []byte {
	q := func(s string) string { return strconv.Quote(s) }
	return []byte(`{"receipt_id":` + q(r.ReceiptID) + `,"timestamp":` + fmt.Sprint(r.Timestamp) + `,"user_nonce":` + q(r.UserNonce) + `,"upstream_host":` + q(r.UpstreamHost) + `,"upstream_path":` + q(r.UpstreamPath) + `,"upstream_cert_sha256":` + q(r.UpstreamCertSHA256) + `,"requested_model":` + q(r.RequestedModel) + `,"upstream_reported_model":` + q(r.UpstreamReportedModel) + `,"request_body_sha256":` + q(r.RequestBodySHA256) + `,"response_body_sha256":` + q(r.ResponseBodySHA256) + `,"streaming":` + fmt.Sprint(r.Streaming) + `,"enclave_pubkey":` + q(r.EnclavePubkey) + `}`)
}

// Sign returns a copy with a signature over the deterministic receipt payload.
func (r Receipt) Sign(private ed25519.PrivateKey) Receipt {
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, r.canonical()))
	return r
}
func (r Receipt) Verify() bool {
	pub, err := base64.StdEncoding.DecodeString(r.EnclavePubkey)
	sig, err2 := base64.StdEncoding.DecodeString(r.Signature)
	return err == nil && err2 == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), r.canonical(), sig)
}

// DeriveReportData implements the protocol's exact REPORT_DATA derivation.
func DeriveReportData(pub ed25519.PublicKey, nonce []byte) [64]byte {
	h := sha512.New()
	_, _ = h.Write([]byte("tee-attest-v1:"))
	_, _ = h.Write(pub)
	_, _ = h.Write(nonce)
	var out [64]byte
	sum := h.Sum(nil)
	for i := range out {
		out[i] = sum[i]
	}
	return out
}

// Store retains finalized receipts and tracks in-flight requests.
type Store struct {
	mu       sync.Mutex
	max      int
	ttl      time.Duration
	now      func() time.Time
	order    []string
	values   map[string]Receipt
	inflight map[string]time.Time
}

func NewStore(max int, ttl time.Duration) *Store {
	if max <= 0 {
		max = MaxReceipts
	}
	if ttl <= 0 {
		ttl = ReceiptTTL
	}
	return &Store{max: max, ttl: ttl, now: time.Now, values: make(map[string]Receipt), inflight: make(map[string]time.Time)}
}
func (s *Store) Begin(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	s.inflight[id] = s.now()
}
func (s *Store) Put(r Receipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	if _, ok := s.values[r.ReceiptID]; !ok {
		s.order = append(s.order, r.ReceiptID)
	}
	delete(s.inflight, r.ReceiptID)
	s.values[r.ReceiptID] = r
	for len(s.order) > s.max {
		delete(s.values, s.order[0])
		s.order = s.order[1:]
	}
}
func (s *Store) Get(id string) (Receipt, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	r, ok := s.values[id]
	if ok {
		return r, true, false
	}
	_, pending := s.inflight[id]
	return Receipt{}, false, pending
}
func (s *Store) expireLocked() {
	cutoff := s.now().Add(-s.ttl)
	for id, t := range s.inflight {
		if t.Before(cutoff) {
			delete(s.inflight, id)
		}
	}
	kept := s.order[:0]
	for _, id := range s.order {
		if r, ok := s.values[id]; ok && time.Unix(r.Timestamp, 0).After(cutoff) {
			kept = append(kept, id)
		} else {
			delete(s.values, id)
		}
	}
	s.order = kept
}

type Service struct {
	enabled  bool
	private  ed25519.PrivateKey
	public   ed25519.PublicKey
	qp       QuoteProvider
	receipts *Store
}

func New(enabled bool) (*Service, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s := &Service{enabled: enabled, public: pub, private: priv, receipts: NewStore(MaxReceipts, ReceiptTTL)}
	if !enabled {
		return s, nil
	}
	qp, err := sevclient.GetQuoteProvider()
	if err != nil || qp == nil || !qp.IsSupported() {
		if os.Getenv("TEE_ALLOW_MOCK") == "1" {
			s.qp = mockQuoteProvider{}
		} else if err != nil {
			return nil, fmt.Errorf("TEE enabled but SEV-SNP quote provider unavailable: %w", err)
		} else {
			return nil, errors.New("TEE enabled but SEV-SNP quote provider is unsupported")
		}
	} else {
		s.qp = qp
	}
	return s, nil
}
func (s *Service) Enabled() bool                { return s != nil && s.enabled }
func (s *Service) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), s.public...) }
func (s *Service) Attestation(nonce []byte) (Attestation, error) {
	if !s.enabled {
		return Attestation{}, errors.New("TEE is disabled")
	}
	if len(nonce) > MaxNonceBytes {
		return Attestation{}, errors.New("nonce exceeds 64 bytes")
	}
	rd := DeriveReportData(s.public, nonce)
	raw, err := s.qp.GetRawQuote(rd)
	if err != nil {
		return Attestation{}, fmt.Errorf("get SEV-SNP quote: %w", err)
	}
	if len(raw) < abi.ReportSize {
		return Attestation{}, errors.New("SEV-SNP quote shorter than report size")
	}
	return Attestation{"amd-sev-snp", "Milan", 196608, 0, base64.StdEncoding.EncodeToString(s.public), hex.EncodeToString(nonce), hex.EncodeToString(rd[:]), base64.StdEncoding.EncodeToString(raw[:abi.ReportSize]), base64.StdEncoding.EncodeToString(raw[abi.ReportSize:])}, nil
}
func (s *Service) Begin(id string) { s.receipts.Begin(id) }
func (s *Service) Finalize(r Receipt) Receipt {
	signed := r.Sign(s.private)
	s.receipts.Put(signed)
	return signed
}
func (s *Service) Receipt(id string) (Receipt, bool, bool) { return s.receipts.Get(id) }

func WithRequest(ctx context.Context, id, nonce string) context.Context {
	ctx = context.WithValue(ctx, receiptContextKey, id)
	return context.WithValue(ctx, nonceContextKey, nonce)
}
func RequestReceiptID(ctx context.Context) string {
	v, _ := ctx.Value(receiptContextKey).(string)
	return v
}
func RequestNonce(ctx context.Context) string { v, _ := ctx.Value(nonceContextKey).(string); return v }

func WithRequestedModel(ctx context.Context, model string) context.Context {
	return context.WithValue(ctx, modelContextKey, model)
}

func RequestedModel(ctx context.Context) string {
	v, _ := ctx.Value(modelContextKey).(string)
	return v
}

// IsAttested reports whether an execution context was created by the TEE inference middleware.
func IsAttested(ctx context.Context) bool { return RequestReceiptID(ctx) != "" }
func (s *Service) Decorator() httptransport.Decorator {
	return func(next http.RoundTripper) http.RoundTripper { return &transport{next: next, service: s} }
}

type transport struct {
	next    http.RoundTripper
	service *Service
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	id := RequestReceiptID(req.Context())
	if !t.service.Enabled() || id == "" {
		return t.next.RoundTrip(req)
	}
	if req.URL == nil {
		return nil, errors.New("attested request has no URL")
	}
	host := strings.ToLower(req.URL.Hostname())
	if _, ok := OfficialHosts[host]; !ok {
		return nil, fmt.Errorf("attested upstream host is not allowed")
	}
	var body []byte
	var err error
	if req.Body != nil {
		body, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, errors.New("unable to read attested request body")
		}
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	requested := extractModel(body)
	if expected := RequestedModel(req.Context()); expected != "" && requested != "" && expected != requested {
		return nil, errors.New("attested request model changed during routing")
	}
	reqBodyHash := sha256.Sum256(body)
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		_ = resp.Body.Close()
		return nil, errors.New("attested upstream response lacks verified TLS certificate")
	}
	certHash := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	receipt := Receipt{ReceiptID: id, Timestamp: time.Now().Unix(), UserNonce: RequestNonce(req.Context()), UpstreamHost: host, UpstreamPath: req.URL.EscapedPath(), UpstreamCertSHA256: hex.EncodeToString(certHash[:]), RequestedModel: requested, Streaming: isStreaming(body), RequestBodySHA256: hex.EncodeToString(reqBodyHash[:]), EnclavePubkey: base64.StdEncoding.EncodeToString(t.service.public)}
	resp.Body = &receiptBody{ReadCloser: resp.Body, hasher: sha256.New(), parser: &modelParser{}, finalize: func(model string, sum []byte) {
		receipt.UpstreamReportedModel = model
		receipt.ResponseBodySHA256 = hex.EncodeToString(sum)
		t.service.Finalize(receipt)
	}}
	return resp, nil
}

type receiptBody struct {
	io.ReadCloser
	hasher   hash.Hash
	parser   *modelParser
	finalize func(string, []byte)
	buf      []byte
	once     sync.Once
}

func (b *receiptBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		_, _ = b.hasher.Write(p[:n])
		b.parser.Add(p[:n])
		b.buf = append(b.buf, p[:n]...)
	}
	if err == io.EOF {
		b.finish()
	}
	return n, err
}
func (b *receiptBody) Close() error { err := b.ReadCloser.Close(); b.finish(); return err }
func (b *receiptBody) finish()      { b.once.Do(func() { b.finalize(b.parser.Model(), b.hasher.Sum(nil)) }) }

type modelParser struct{ buf []byte }

func (p *modelParser) Add(b []byte) {
	if len(p.buf) < 1<<20 {
		p.buf = append(p.buf, b...)
		if len(p.buf) > 1<<20 {
			p.buf = p.buf[:1<<20]
		}
	}
}
func (p *modelParser) Model() string {
	s := string(p.buf)
	for _, key := range []string{`"model":"`, `"model": "`, `data: {"model":"`, `data: {"model": "`} {
		i := strings.LastIndex(s, key)
		if i < 0 {
			continue
		}
		rest := s[i+len(key):]
		if j := strings.IndexByte(rest, '"'); j >= 0 {
			return rest[:j]
		}
	}
	return ""
}
func extractModel(b []byte) string { return (&modelParser{buf: b}).Model() }
func ExtractModel(b []byte) string { return extractModel(b) }
func isStreaming(b []byte) bool    { return strings.Contains(string(b), `"stream":true`) }
