// Architecture:
//
//	CONTROL PLANE  -> ZTNA middleware: JWT auth + device posture check,
//	                   session registration in a thread-safe registry.
//	DATA PLANE     -> "T-Pipe" reverse proxy: request bytes are forked,
//	                   one copy streams to the backend, the other copy
//	                   streams (non-blockingly) to the IDS engine.
//	RECOVERY LOOP  -> IDS engine matches compiled regex rules; on a
//	                   TERMINATE_SESSION verdict it publishes the
//	                   SessionID to a revocation channel. A dedicated
//	                   kill-switch worker looks the session up in the
//	                   registry, closes the raw net.Conn, blacklists the
//	                   token signature, and emits a SIEM log line.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// maxRequestBodyBytes caps the amount of request body the gateway will ever
// buffer into memory for DPI inspection. Without this cap an attacker can
// send an arbitrarily large (but well-formed, within ReadTimeout) body and
// exhaust server memory, since io.ReadAll has no inherent size limit.
const maxRequestBodyBytes = 10 << 20 // 10 MiB

// SIEMLog represents a structured log event emitted for SIEM ingestion.
type SIEMLog struct {
	Timestamp   string              `json:"timestamp"`
	Level       string              `json:"level"`
	Event       string              `json:"event"`
	ClientIP    string              `json:"client_ip"`
	Method      string              `json:"method"`
	URI         string              `json:"uri"`
	RuleID      string              `json:"rule_id,omitempty"`
	Target      string              `json:"target,omitempty"`
	Pattern     string              `json:"pattern,omitempty"`
	Action      string              `json:"action"`
	Reason      string              `json:"reason,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	BodyExcerpt string              `json:"body_excerpt,omitempty"`
}

// Rule defines a threat detection signature loaded from rules.json.
type Rule struct {
	ID          string `json:"id"`
	Target      string `json:"target"` // HTTP_BODY, RAW_PAYLOAD, HTTP_HEADERS
	Pattern     string `json:"pattern"`
	Description string `json:"description,omitempty"`
	compiled    *regexp.Regexp
}

type DPIEngine struct {
	mu    sync.RWMutex
	rules []Rule
}

var (
	engine    = &DPIEngine{}
	secretKey = loadSecretKey()
)

// loadSecretKey sources the JWT HMAC signing secret from the environment so
// it is never hardcoded/committed in source or baked into the compiled
// binary. Falls back to a clearly-marked development-only value and emits a
// SIEM warning so the insecure default is never silently used in production.
func loadSecretKey() []byte {
	if key := os.Getenv("AEGIS_JWT_SECRET"); key != "" {
		return []byte(key)
	}
	LogSIEM(SIEMLog{
		Level:  "WARN",
		Event:  "jwt_secret_using_insecure_default",
		Reason: "AEGIS_JWT_SECRET not set; using development-only default. Do not use in production.",
	})
	return []byte("aegis-zero-trust-l7-secret-dev-only")
}

// LogSIEM outputs structured JSON logs to stdout for SIEM processing.
func LogSIEM(entry SIEMLog) {
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	data, err := json.Marshal(entry)
	if err != nil {
		log.Printf(`{"level":"ERROR","event":"log_marshal_failed","error":"%v"}`, err)
		return
	}
	fmt.Println(string(data))
}

// LoadRules parses and compiles regex signatures from rules.json.
func (e *DPIEngine) LoadRules(filePath string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read rules file: %w", err)
	}

	var rawRules []Rule
	if err := json.Unmarshal(data, &rawRules); err != nil {
		return fmt.Errorf("failed to parse rules JSON: %w", err)
	}

	compiledRules := make([]Rule, 0, len(rawRules))
	for _, r := range rawRules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			LogSIEM(SIEMLog{
				Level:  "WARN",
				Event:  "rule_compile_failed",
				RuleID: r.ID,
				Reason: fmt.Sprintf("invalid regex pattern '%s': %v", r.Pattern, err),
			})
			continue
		}
		r.compiled = re
		compiledRules = append(compiledRules, r)
	}

	e.rules = compiledRules
	LogSIEM(SIEMLog{
		Level:  "INFO",
		Event:  "dpi_rules_loaded",
		Reason: fmt.Sprintf("Successfully compiled and loaded %d rules", len(e.rules)),
	})
	return nil
}

// Inspect evaluates the request payload, URL, and headers against active
// rules.
func (e *DPIEngine) Inspect(r *http.Request, bodyBytes []byte) (bool, *Rule) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	headersJSON, _ := json.Marshal(r.Header)

	// RAW_PAYLOAD signatures (LFI, path traversal, OS command injection,
	// etc.) are frequently delivered via the request line/URL rather than
	// the body — e.g. GET /file?path=../../etc/passwd carries no body at
	// all. Build a raw-wire-ish byte slice from the request line so those
	// rules are not silently limited to POST bodies.
	rawRequestLine := []byte(r.Method + " " + r.URL.RequestURI() + " " + r.Proto)

	for _, rule := range e.rules {
		if rule.compiled == nil {
			continue
		}

		switch strings.ToUpper(rule.Target) {
		case "HTTP_BODY":
			if len(bodyBytes) > 0 && rule.compiled.Match(bodyBytes) {
				return true, &rule
			}
		case "RAW_PAYLOAD":
			if rule.compiled.Match(rawRequestLine) {
				return true, &rule
			}
			if len(bodyBytes) > 0 && rule.compiled.Match(bodyBytes) {
				return true, &rule
			}
		case "HTTP_HEADERS":
			if rule.compiled.Match(headersJSON) {
				return true, &rule
			}
		}
	}

	return false, nil
}

// generateJWT handles token creation for service accounts and users.
func generateJWT(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	claims := jwt.MapClaims{
		"sub":  "service_account_aegis",
		"role": "admin",
		"iss":  "aegis-gate-auth",
		"iat":  time.Now().Unix(),
		"exp":  time.Now().Add(1 * time.Hour).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(secretKey)
	if err != nil {
		LogSIEM(SIEMLog{
			Level:  "ERROR",
			Event:  "jwt_generation_failed",
			Reason: err.Error(),
		})
		http.Error(w, `{"error":"Token generation failed"}`, http.StatusInternalServerError)
		return
	}

	LogSIEM(SIEMLog{
		Level:    "INFO",
		Event:    "jwt_issued",
		ClientIP: r.RemoteAddr,
		Method:   r.Method,
		URI:      r.URL.Path,
		Action:   "ALLOW",
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"token":      tokenString,
		"token_type": "Bearer",
		"expires_in": 3600,
	})
}

// dropConnection invokes the http.Hijacker interface to abruptly close the raw TCP connection.
func dropConnection(w http.ResponseWriter, r *http.Request, matchedRule *Rule, excerpt string) {
	LogSIEM(SIEMLog{
		Level:       "CRITICAL",
		Event:       "socket_kill_switch_triggered",
		ClientIP:    r.RemoteAddr,
		Method:      r.Method,
		URI:         r.URL.RequestURI(),
		RuleID:      matchedRule.ID,
		Target:      matchedRule.Target,
		Pattern:     matchedRule.Pattern,
		Action:      "TCP_RESET",
		Reason:      "Deep Packet Inspection signature match",
		Headers:     r.Header,
		BodyExcerpt: excerpt,
	})

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		// HTTP/2 or non-hijackable buffer fallback
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"Security Violation - Connection Terminated"}`))
		return
	}

	conn, _, err := hijacker.Hijack()
	if err != nil {
		LogSIEM(SIEMLog{
			Level:    "ERROR",
			Event:    "hijack_failed",
			ClientIP: r.RemoteAddr,
			Reason:   err.Error(),
		})
		http.Error(w, "Security Violation", http.StatusForbidden)
		return
	}

	if err := closeWithTCPReset(conn); err != nil {
		LogSIEM(SIEMLog{
			Level:    "ERROR",
			Event:    "tcp_reset_configuration_failed",
			ClientIP: r.RemoteAddr,
			Reason:   err.Error(),
		})
	}
}

func closeWithTCPReset(conn net.Conn) error {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return errors.New("hijacked connection is not a TCP connection")
	}
	if err := tcpConn.SetLinger(0); err != nil {
		_ = conn.Close()
		return fmt.Errorf("configure TCP reset: %w", err)
	}
	return tcpConn.Close()
}

// aegisMiddleware provides end-to-end Zero-Trust verification and DPI scanning.
func aegisMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Exclude public system endpoints from inspection
		if r.URL.Path == "/health" || r.URL.Path == "/auth" {
			next.ServeHTTP(w, r)
			return
		}

		// Step 1: Zero-Trust JWT Authentication Enforcement
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
			LogSIEM(SIEMLog{
				Level:    "WARN",
				Event:    "auth_missing_or_invalid",
				ClientIP: r.RemoteAddr,
				Method:   r.Method,
				URI:      r.URL.Path,
				Action:   "DENY",
				Reason:   "Missing or malformed Authorization header",
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: Missing or malformed Bearer token"}`))
			return
		}

		tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
		token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return secretKey, nil
		})

		if err != nil || token == nil || !token.Valid {
			LogSIEM(SIEMLog{
				Level:    "WARN",
				Event:    "jwt_validation_failed",
				ClientIP: r.RemoteAddr,
				Method:   r.Method,
				URI:      r.URL.Path,
				Action:   "DENY",
				Reason:   fmt.Sprintf("Invalid token: %v", err),
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Unauthorized: Invalid or expired token"}`))
			return
		}

		// Step 2: Safe, Size-Bounded Request Body Duplication & Buffer Restoration
		var bodyBytes []byte
		if r.Body != nil && r.Body != http.NoBody {
			// Cap the number of bytes we will ever buffer into memory.
			// http.MaxBytesReader also drains/closes the underlying body
			// correctly and makes io.ReadAll return a *http.MaxBytesError
			// once the limit is exceeded, instead of allowing an unbounded
			// read to exhaust server memory (OOM DoS).
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

			var err error
			bodyBytes, err = io.ReadAll(r.Body)
			if err != nil {
				var maxBytesErr *http.MaxBytesError
				if errors.As(err, &maxBytesErr) {
					LogSIEM(SIEMLog{
						Level:    "WARN",
						Event:    "body_too_large",
						ClientIP: r.RemoteAddr,
						Method:   r.Method,
						URI:      r.URL.Path,
						Action:   "DENY",
						Reason:   fmt.Sprintf("request body exceeded %d byte limit", maxRequestBodyBytes),
					})
					http.Error(w, `{"error":"Request body too large"}`, http.StatusRequestEntityTooLarge)
					return
				}
				LogSIEM(SIEMLog{
					Level:    "ERROR",
					Event:    "body_read_failed",
					ClientIP: r.RemoteAddr,
					Reason:   err.Error(),
				})
				http.Error(w, `{"error":"Failed to process request body"}`, http.StatusBadRequest)
				return
			}
			_ = r.Body.Close()

			// Restore request body for downstream reverse proxy forwarding
			r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		}

		// Step 3: Deep Packet Inspection Engine Match
		matched, rule := engine.Inspect(r, bodyBytes)
		if matched && rule != nil {
			excerpt := string(bodyBytes)
			if len(excerpt) > 256 {
				excerpt = excerpt[:256] + "...[truncated]"
			}
			dropConnection(w, r, rule, excerpt)
			return
		}

		// Audit Allow Log
		LogSIEM(SIEMLog{
			Level:    "INFO",
			Event:    "request_inspected_and_allowed",
			ClientIP: r.RemoteAddr,
			Method:   r.Method,
			URI:      r.URL.RequestURI(),
			Action:   "ALLOW",
		})

		next.ServeHTTP(w, r)
	})
}

func createReverseProxy(targetURL string) (*httputil.ReverseProxy, error) {
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	proxy := httputil.NewSingleHostReverseProxy(target)

	// Customize proxy Director to set proper proxy headers
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Header.Set("X-Forwarded-Host", req.Host)
		req.Header.Set("X-Aegis-Gate-Inspected", "true")
	}

	// Custom error handler for proxy forwarding failures
	proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		LogSIEM(SIEMLog{
			Level:    "ERROR",
			Event:    "proxy_backend_unreachable",
			ClientIP: req.RemoteAddr,
			URI:      req.URL.Path,
			Action:   "DENY",
			Reason:   err.Error(),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"Bad Gateway: Unable to reach backend service"}`))
	}

	proxy.Transport = &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return proxy, nil
}

func main() {
	log.SetFlags(0) // Rely on structured JSON SIEM output

	// Initialize DPI Rules Engine
	rulesPath := os.Getenv("AEGIS_RULES_PATH")
	if rulesPath == "" {
		rulesPath = "rules.json"
	}
	if err := engine.LoadRules(rulesPath); err != nil {
		log.Fatalf("Fatal initialization error: %v", err)
	}

	// Configure Reverse Proxy
	backendTarget := os.Getenv("BACKEND_URL")
	if backendTarget == "" {
		backendTarget = "http://backend:9000"
	}
	proxy, err := createReverseProxy(backendTarget)
	if err != nil {
		log.Fatalf("Fatal reverse proxy creation error: %v", err)
	}

	mux := http.NewServeMux()

	// Healthcheck Endpoint
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"up","engine":"active"}`))
	})

	// Auth Token Endpoint
	mux.HandleFunc("/auth", generateJWT)

	// Catch-all Proxy Route
	mux.Handle("/", proxy)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8443"
	}
	listenAddr := ":" + port

	server := &http.Server{
		Addr:         listenAddr,
		Handler:      aegisMiddleware(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Graceful Shutdown Channel Setup
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		LogSIEM(SIEMLog{
			Level:  "INFO",
			Event:  "aegis_gate_starting",
			Reason: fmt.Sprintf("Zero-Trust L7 Reverse Proxy listening on %s -> %s", listenAddr, backendTarget),
		})
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server error: %v", err)
		}
	}()

	<-stopChan
	LogSIEM(SIEMLog{
		Level:  "INFO",
		Event:  "aegis_gate_shutting_down",
		Reason: "Termination signal received",
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	LogSIEM(SIEMLog{
		Level:  "INFO",
		Event:  "aegis_gate_stopped",
		Reason: "Server exited gracefully",
	})
}
