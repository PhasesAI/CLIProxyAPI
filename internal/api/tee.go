package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/tee"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/httptransport"
)

func isInferencePath(path string) bool {
	return strings.HasPrefix(path, "/v1/chat/completions") || strings.HasPrefix(path, "/v1/completions") || strings.HasPrefix(path, "/v1/responses") || strings.HasPrefix(path, "/backend-api/codex/responses")
}

func newReceiptID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "rcpt_invalid"
	}
	return "rcpt_" + hex.EncodeToString(b)
}

func (s *Server) teeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.tee == nil || !s.tee.Enabled() || !isInferencePath(c.Request.URL.Path) {
			c.Next()
			return
		}
		id := newReceiptID()
		nonce := strings.TrimSpace(c.GetHeader("X-Verify-Nonce"))
		if nonce != "" {
			decoded, err := hex.DecodeString(nonce)
			if err != nil || len(decoded) > tee.MaxNonceBytes {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid verification nonce"})
				return
			}
			nonce = hex.EncodeToString(decoded)
		}
		s.tee.Begin(id)
		ctx := tee.WithRequest(c.Request.Context(), id, nonce)
		if c.Request.Body != nil {
			body, err := io.ReadAll(c.Request.Body)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "unable to read inference request"})
				return
			}
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
			ctx = tee.WithRequestedModel(ctx, tee.ExtractModel(body))
		}
		ctx = httptransport.WithDecorator(ctx, s.tee.Decorator())
		c.Request = c.Request.WithContext(ctx)
		c.Header("X-Receipt-Id", id)
		c.Header("X-TEE-Signature-Available", "true")
		c.Next()
	}
}

func (s *Server) teeRoutes() {
	s.engine.GET("/v1/tee/attestation", func(c *gin.Context) {
		if s.tee == nil || !s.tee.Enabled() {
			c.JSON(http.StatusNotFound, gin.H{"error": "TEE attestation is disabled"})
			return
		}
		nonceHex := strings.TrimSpace(c.Query("nonce"))
		var nonce []byte
		var err error
		if nonceHex != "" {
			nonce, err = hex.DecodeString(nonceHex)
			if err != nil || len(nonce) > tee.MaxNonceBytes {
				c.JSON(http.StatusBadRequest, gin.H{"error": "nonce must be at most 64 hex-decoded bytes"})
				return
			}
		}
		attestation, err := s.tee.Attestation(nonce)
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "TEE attestation unavailable"})
			return
		}
		c.JSON(http.StatusOK, attestation)
	})
	s.engine.GET("/v1/tee/receipt/:id", func(c *gin.Context) {
		if s.tee == nil || !s.tee.Enabled() {
			c.JSON(http.StatusNotFound, gin.H{"error": "TEE attestation is disabled"})
			return
		}
		r, ok, pending := s.tee.Receipt(c.Param("id"))
		if pending {
			c.Status(http.StatusAccepted)
			return
		}
		if !ok {
			c.Status(http.StatusNotFound)
			return
		}
		c.JSON(http.StatusOK, r)
	})
}
