package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/google/go-sev-guest/abi"
	spb "github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-sev-guest/validate"
	"github.com/google/go-sev-guest/verify"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/tee"
)

type checks struct{ failed bool }

func (c *checks) check(name string, err error) {
	if err != nil {
		c.failed = true
		fmt.Printf("FAIL %-28s %v\n", name, err)
	} else {
		fmt.Printf("PASS %-28s\n", name)
	}
}

func main() {
	base := flag.String("base-url", "http://127.0.0.1:8317", "CLIProxyAPI base URL")
	receiptID := flag.String("receipt-id", "", "receipt ID to verify")
	responseFile := flag.String("response-file", "", "local response bytes to hash")
	expectedNonce := flag.String("expected-nonce", "", "expected nonce in hex")
	expectedMeasurement := flag.String("expected-measurement", "", "expected 48-byte measurement in hex")
	allowMock := flag.Bool("allow-mock", false, "allow mock attestation reports")
	flag.Parse()
	_ = allowMock
	result := &checks{}
	client := &http.Client{}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		fmt.Println("FAIL nonce generation", err)
		os.Exit(1)
	}
	nonceHex := hex.EncodeToString(nonce)
	attBytes, err := get(client, strings.TrimRight(*base, "/")+"/v1/tee/attestation?nonce="+nonceHex)
	result.check("attestation fetch", err)
	if err != nil {
		os.Exit(1)
	}
	pub, _ := base64.StdEncoding.DecodeString(ojson.GetBytes(attBytes, "ed25519_pubkey").String())
	reportedNonce, _ := hex.DecodeString(ojson.GetBytes(attBytes, "nonce_hex").String())
	reportData, _ := hex.DecodeString(ojson.GetBytes(attBytes, "report_data_hex").String())
	want := sha512.Sum512(append(append([]byte("tee-attest-v1:"), pub...), reportedNonce...))
	result.check("REPORT_DATA binding", func() error {
		if !strings.EqualFold(hex.EncodeToString(want[:]), hex.EncodeToString(reportData)) {
			return fmt.Errorf("REPORT_DATA mismatch")
		}
		return nil
	}())
	result.check("nonce echo", func() error {
		if !strings.EqualFold(hex.EncodeToString(reportedNonce), nonceHex) {
			return fmt.Errorf("nonce mismatch")
		}
		return nil
	}())
	if *expectedNonce != "" {
		result.check("expected nonce", func() error {
			if !strings.EqualFold(*expectedNonce, hex.EncodeToString(reportedNonce)) {
				return fmt.Errorf("expected nonce mismatch")
			}
			return nil
		}())
	}
	report, _ := base64.StdEncoding.DecodeString(ojson.GetBytes(attBytes, "report_b64").String())
	certTable, _ := base64.StdEncoding.DecodeString(ojson.GetBytes(attBytes, "cert_table_b64").String())
	policy, _ := abi.ParseSnpPolicy(196608)
	result.check("guest policy", func() error {
		if policy.Debug || !policy.SMT || policy.MigrateMA {
			return fmt.Errorf("policy flags do not match 0x30000")
		}
		return nil
	}())
	product := &spb.SevProduct{Name: spb.SevProduct_SEV_PRODUCT_MILAN}
	if *allowMock {
		fmt.Println("SKIP AMD signature and CRL      mock verification explicitly allowed")
	} else {
		result.check("AMD signature and CRL", verify.RawSnpReportContext(context.Background(), report, &verify.Options{CheckRevocations: true, Product: product}))
	}
	vmpl := 0
	measurement, errMeasurement := hex.DecodeString(*expectedMeasurement)
	if *expectedMeasurement != "" {
		result.check("measurement format", errMeasurement)
		if errMeasurement == nil && len(measurement) != abi.MeasurementSize {
			result.check("measurement length", fmt.Errorf("want %d bytes", abi.MeasurementSize))
		}
	}
	if *allowMock {
		fmt.Println("SKIP report properties          mock verification explicitly allowed")
	} else {
		result.check("report properties", validateReportProperties(report, certTable, policy, reportData, &vmpl, measurement, product))
	}
	if len(pub) != ed25519.PublicKeySize {
		result.check("enclave public key", fmt.Errorf("invalid public key length"))
	}
	if *receiptID == "" {
		fmt.Println("SKIP receipt verification       no --receipt-id supplied")
	} else {
		receiptBytes, err := get(client, strings.TrimRight(*base, "/")+"/v1/tee/receipt/"+*receiptID)
		result.check("receipt fetch", err)
		if err == nil {
			r := teeReceipt{ReceiptID: ojson.GetBytes(receiptBytes, "receipt_id").String(), Timestamp: ojson.GetBytes(receiptBytes, "timestamp").Int(), UserNonce: ojson.GetBytes(receiptBytes, "user_nonce").String(), UpstreamHost: ojson.GetBytes(receiptBytes, "upstream_host").String(), UpstreamPath: ojson.GetBytes(receiptBytes, "upstream_path").String(), UpstreamCertSHA256: ojson.GetBytes(receiptBytes, "upstream_cert_sha256").String(), RequestedModel: ojson.GetBytes(receiptBytes, "requested_model").String(), UpstreamReportedModel: ojson.GetBytes(receiptBytes, "upstream_reported_model").String(), RequestBodySHA256: ojson.GetBytes(receiptBytes, "request_body_sha256").String(), ResponseBodySHA256: ojson.GetBytes(receiptBytes, "response_body_sha256").String(), Streaming: ojson.GetBytes(receiptBytes, "streaming").Bool(), EnclavePubkey: ojson.GetBytes(receiptBytes, "enclave_pubkey").String(), Signature: ojson.GetBytes(receiptBytes, "signature").String()}
			result.check("receipt ID", func() error {
				if r.ReceiptID != *receiptID {
					return fmt.Errorf("receipt ID mismatch")
				}
				return nil
			}())
			result.check("receipt signature", verifyReceipt(r, pub))
			result.check("official upstream host", func() error {
				if _, ok := tee.OfficialHosts[strings.ToLower(r.UpstreamHost)]; !ok {
					return fmt.Errorf("host %q is not official", r.UpstreamHost)
				}
				return nil
			}())
			result.check("model provenance", func() error {
				if r.RequestedModel == "" || r.RequestedModel != r.UpstreamReportedModel {
					return fmt.Errorf("requested=%q reported=%q", r.RequestedModel, r.UpstreamReportedModel)
				}
				return nil
			}())
			if *expectedNonce != "" {
				result.check("receipt nonce", func() error {
					if r.UserNonce != strings.ToLower(*expectedNonce) {
						return fmt.Errorf("receipt nonce mismatch")
					}
					return nil
				}())
			}
			if *responseFile != "" {
				data, readErr := os.ReadFile(*responseFile)
				if readErr != nil {
					result.check("response file", readErr)
				} else {
					sum := sha256.Sum256(data)
					result.check("response hash", func() error {
						if !strings.EqualFold(hex.EncodeToString(sum[:]), r.ResponseBodySHA256) {
							return fmt.Errorf("response hash mismatch")
						}
						return nil
					}())
				}
			}
		}
	}
	if result.failed {
		os.Exit(1)
	}
}

type teeReceipt struct {
	ReceiptID                                                                                                                                                         string
	Timestamp                                                                                                                                                         int64
	UserNonce, UpstreamHost, UpstreamPath, UpstreamCertSHA256, RequestedModel, UpstreamReportedModel, RequestBodySHA256, ResponseBodySHA256, EnclavePubkey, Signature string
	Streaming                                                                                                                                                         bool
}

func (r teeReceipt) canonical() []byte {
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	return []byte(fmt.Sprintf(`{"receipt_id":%s,"timestamp":%d,"user_nonce":%s,"upstream_host":%s,"upstream_path":%s,"upstream_cert_sha256":%s,"requested_model":%s,"upstream_reported_model":%s,"request_body_sha256":%s,"response_body_sha256":%s,"streaming":%t,"enclave_pubkey":%s}`, q(r.ReceiptID), r.Timestamp, q(r.UserNonce), q(r.UpstreamHost), q(r.UpstreamPath), q(r.UpstreamCertSHA256), q(r.RequestedModel), q(r.UpstreamReportedModel), q(r.RequestBodySHA256), q(r.ResponseBodySHA256), r.Streaming, q(r.EnclavePubkey)))
}
func verifyReceipt(r teeReceipt, pub []byte) error {
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), r.canonical(), sig) {
		return fmt.Errorf("signature invalid")
	}
	return nil
}

func validateReportProperties(rawReport, certTable []byte, policy abi.SnpPolicy, reportData []byte, vmpl *int, measurement []byte, product *spb.SevProduct) error {
	_ = certTable
	report, err := abi.ReportToProto(rawReport)
	if err != nil {
		return fmt.Errorf("decode report: %w", err)
	}
	attestation, err := verify.GetAttestationFromReportContext(context.Background(), report, &verify.Options{Product: product})
	if err != nil {
		return fmt.Errorf("reconstruct KDS attestation: %w", err)
	}
	return validate.SnpAttestation(attestation, &validate.Options{GuestPolicy: policy, ReportData: reportData, VMPL: vmpl, Measurement: measurement})
}
func get(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, nil
}
