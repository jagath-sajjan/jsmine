package fetch

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/andybalholm/brotli"

	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/scope"
)

const (
	defaultBackoffBase   = 200 * time.Millisecond
	maxRetryAfterDelay   = 30 * time.Second
	minRatioCheckBytes   = 4096
	defaultAcceptEnc     = "gzip, br, deflate"
	defaultMaxIdleConns  = 100
	defaultIdlePerHost   = 20
	defaultIdleConnTTL   = 90 * time.Second
	defaultTLSHandshake  = 10 * time.Second
	defaultDialTimeout   = 10 * time.Second
	defaultKeepAliveTime = 30 * time.Second
)

// OutOfScopeError is returned whenever a request or redirect targets a URL
// rejected by the scope gate. The request is never sent.
type OutOfScopeError struct {
	URL    string
	Reason string
}

func (e *OutOfScopeError) Error() string {
	return fmt.Sprintf("out of scope %q: %s", e.URL, e.Reason)
}

// BodyTooLargeError is returned when an HTTP response exceeds configured raw
// or decompressed byte limits.
type BodyTooLargeError struct {
	URL        string
	Limit      int64
	Compressed bool
}

func (e *BodyTooLargeError) Error() string {
	kind := "decompressed"
	if e.Compressed {
		kind = "raw"
	}
	return fmt.Sprintf("%s response body for %q exceeds limit of %d bytes", kind, e.URL, e.Limit)
}

// DecompressRatioError is returned when a compressed response expands beyond
// the configured maximum decompression ratio.
type DecompressRatioError struct {
	URL               string
	RawBytes          int64
	DecompressedBytes int64
	MaxRatio          int
}

func (e *DecompressRatioError) Error() string {
	return fmt.Sprintf("decompression ratio exceeded for %q (%d -> %d bytes, max %d:1)",
		e.URL, e.RawBytes, e.DecompressedBytes, e.MaxRatio)
}

// Response represents a completed, safely bounded HTTP response.
type Response struct {
	URL             string
	StatusCode      int
	Header          http.Header
	ContentType     string
	ContentEncoding string
	Body            []byte
	RawBytes        int64
	Redirects       []string
}

// Options configures a hardened scope-gated HTTP Client.
type Options struct {
	Scope       *scope.Gate
	Limits      limits.Limits
	Rate        float64
	Timeout     time.Duration
	Retries     int
	Headers     []string
	Cookie      string
	UserAgent   string
	Proxy       string
	Insecure    bool
	Logger      *slog.Logger
	Transport   http.RoundTripper
	BackoffBase time.Duration
}

// Client performs rate-limited, retry-aware, scope-gated HTTP GET requests.
type Client struct {
	httpClient  *http.Client
	transport   *http.Transport
	scope       *scope.Gate
	limits      limits.Limits
	limiter     *RateLimiter
	retries     int
	headers     http.Header
	cookie      string
	userAgent   string
	logger      *slog.Logger
	backoffBase time.Duration
}

// New constructs a Client enforcing scope, rate limiting, retries, proxy, TLS,
// and hostile-response caps.
func New(opts Options) (*Client, error) {
	if opts.Scope == nil {
		return nil, errors.New("fetch client requires a non-nil scope gate")
	}
	lim := opts.Limits
	if lim == (limits.Limits{}) {
		lim = limits.Default()
	}
	if err := lim.Validate(); err != nil {
		return nil, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.Rate <= 0 {
		opts.Rate = 10
	}
	if opts.Retries < 0 {
		opts.Retries = 0
	}
	if opts.BackoffBase <= 0 {
		opts.BackoffBase = defaultBackoffBase
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	parsedHeaders := make(http.Header, len(opts.Headers))
	for _, raw := range opts.Headers {
		name, val, ok := strings.Cut(raw, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("invalid header %q: expected \"Name: Value\"", raw)
		}
		if strings.ContainsAny(raw, "\r\n") {
			return nil, fmt.Errorf("invalid header %q: must not contain CR/LF", raw)
		}
		parsedHeaders.Add(strings.TrimSpace(name), strings.TrimSpace(val))
	}
	if strings.ContainsAny(opts.Cookie, "\r\n") {
		return nil, errors.New("cookie must not contain CR/LF")
	}

	var baseTransport *http.Transport
	var rt http.RoundTripper
	if opts.Transport != nil {
		rt = opts.Transport
	} else {
		baseTransport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   defaultDialTimeout,
				KeepAlive: defaultKeepAliveTime,
			}).DialContext,
			MaxIdleConns:        defaultMaxIdleConns,
			MaxIdleConnsPerHost: defaultIdlePerHost,
			IdleConnTimeout:     defaultIdleConnTTL,
			TLSHandshakeTimeout: defaultTLSHandshake,
			// Disable transparent gzip so decompression always enforces byte and ratio caps.
			DisableCompression: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: opts.Insecure, // #nosec G402 -- explicit opt-in via --insecure
			},
		}
		if opts.Proxy != "" {
			proxyURL, err := url.Parse(opts.Proxy)
			if err != nil {
				return nil, fmt.Errorf("parse proxy URL %q: %w", opts.Proxy, err)
			}
			baseTransport.Proxy = http.ProxyURL(proxyURL)
		}
		rt = baseTransport
	}

	c := &Client{
		transport:   baseTransport,
		scope:       opts.Scope,
		limits:      lim,
		limiter:     NewRateLimiter(opts.Rate, 1),
		retries:     opts.Retries,
		headers:     parsedHeaders,
		cookie:      opts.Cookie,
		userAgent:   opts.UserAgent,
		logger:      logger,
		backoffBase: opts.BackoffBase,
	}

	c.httpClient = &http.Client{
		Transport: rt,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > c.limits.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", c.limits.MaxRedirects)
			}
			if req.Response != nil {
				if rawLoc := strings.TrimSpace(req.Response.Header.Get("Location")); strings.Contains(rawLoc, "://") {
					if ok, reason := c.scope.Allowed(rawLoc); !ok {
						c.logger.Debug("redirect blocked by scope gate", "location", rawLoc, "reason", reason)
						return &OutOfScopeError{URL: rawLoc, Reason: reason}
					}
				}
			}
			if ok, reason := c.scope.AllowedURL(req.URL); !ok {
				c.logger.Debug("redirect blocked by scope gate", "url", req.URL.String(), "reason", reason)
				return &OutOfScopeError{URL: req.URL.String(), Reason: reason}
			}
			return nil
		},
	}

	return c, nil
}

// CloseIdleConnections releases idle keep-alive connections held by the pool.
func (c *Client) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

// Get fetches rawURL using GET after validating it against the scope gate.
// Out-of-scope URLs return *OutOfScopeError immediately and are never sent.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	if ok, reason := c.scope.Allowed(rawURL); !ok {
		c.logger.Debug("request blocked by scope gate", "url", rawURL, "reason", reason)
		return nil, &OutOfScopeError{URL: rawURL, Reason: reason}
	}

	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, fmt.Errorf("rate limit wait for %q: %w", rawURL, err)
		}

		resp, retryAfter, retryable, err := c.doOnce(ctx, rawURL)
		if err == nil {
			return resp, nil
		}
		lastErr = err

		var oos *OutOfScopeError
		var tooLarge *BodyTooLargeError
		var ratioErr *DecompressRatioError
		if errors.As(err, &oos) || errors.As(err, &tooLarge) || errors.As(err, &ratioErr) {
			return nil, err
		}
		if !retryable || attempt == c.retries || ctx.Err() != nil {
			break
		}

		delay := c.retryDelay(attempt, retryAfter)
		c.logger.Debug("retrying request", "url", rawURL, "attempt", attempt+1, "delay", delay, "err", err)
		if err := sleepContext(ctx, delay); err != nil {
			return nil, fmt.Errorf("retry cancelled for %q: %w", rawURL, err)
		}
	}
	return nil, lastErr
}

func (c *Client) doOnce(ctx context.Context, rawURL string) (*Response, time.Duration, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, false, fmt.Errorf("build request %q: %w", rawURL, err)
	}
	req.Header.Set("Accept-Encoding", defaultAcceptEnc)
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	for k, vals := range c.headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}

	var redirects []string
	client := *c.httpClient
	prevCheck := c.httpClient.CheckRedirect
	client.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
		if err := prevCheck(nextReq, via); err != nil {
			return err
		}
		redirects = append(redirects, nextReq.URL.String())
		return nil
	}

	httpResp, err := client.Do(req)
	if err != nil {
		var oos *OutOfScopeError
		if errors.As(err, &oos) {
			return nil, 0, false, oos
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) && errors.As(urlErr.Err, &oos) {
			return nil, 0, false, oos
		}
		return nil, 0, ctx.Err() == nil, fmt.Errorf("http get %q: %w", rawURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		_ = httpResp.Body.Close()
	}()

	finalURL := httpResp.Request.URL.String()
	if isRetryableStatus(httpResp.StatusCode) {
		ra := parseRetryAfter(httpResp.Header.Get("Retry-After"))
		return nil, ra, true, fmt.Errorf("http %d for %q", httpResp.StatusCode, finalURL)
	}

	body, rawBytes, err := c.readBody(finalURL, httpResp.Body, httpResp.Header.Get("Content-Encoding"))
	if err != nil {
		return nil, 0, false, err
	}

	return &Response{
		URL:             finalURL,
		StatusCode:      httpResp.StatusCode,
		Header:          httpResp.Header.Clone(),
		ContentType:     httpResp.Header.Get("Content-Type"),
		ContentEncoding: httpResp.Header.Get("Content-Encoding"),
		Body:            body,
		RawBytes:        rawBytes,
		Redirects:       redirects,
	}, 0, false, nil
}

type countingReader struct {
	r     io.Reader
	limit int64
	count int64
	url   string
}

func (cr *countingReader) Read(p []byte) (int, error) {
	if cr.count >= cr.limit {
		var probe [1]byte
		n, err := cr.r.Read(probe[:])
		if n > 0 {
			cr.count += int64(n)
			return 0, &BodyTooLargeError{URL: cr.url, Limit: cr.limit, Compressed: true}
		}
		return 0, err
	}
	remain := cr.limit - cr.count
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := cr.r.Read(p)
	cr.count += int64(n)
	return n, err
}

func (c *Client) readBody(finalURL string, body io.Reader, encoding string) ([]byte, int64, error) {
	cr := &countingReader{
		r:     body,
		limit: c.limits.MaxResponseBytes,
		url:   finalURL,
	}

	enc := strings.ToLower(strings.TrimSpace(encoding))
	if strings.Contains(enc, ",") {
		return nil, cr.count, fmt.Errorf("unsupported stacked content-encoding %q for %q", encoding, finalURL)
	}

	var reader io.Reader = cr
	var closer io.Closer
	switch enc {
	case "", "identity":
		// plain body
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(cr)
		if err != nil {
			return nil, cr.count, fmt.Errorf("open gzip reader for %q: %w", finalURL, err)
		}
		reader = gr
		closer = gr
	case "br":
		reader = brotli.NewReader(cr)
	case "deflate":
		// Peek up to 2 bytes safely via buffered reader to support zlib-wrapped
		// (RFC 7230) and raw deflate streams.
		rawPrefix := make([]byte, 2)
		n, err := io.ReadFull(cr, rawPrefix)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, cr.count, fmt.Errorf("read deflate header for %q: %w", finalURL, err)
		}
		combined := io.MultiReader(bytes.NewReader(rawPrefix[:n]), cr)
		if zr, zerr := zlib.NewReader(combined); zerr == nil {
			reader = zr
			closer = zr
		} else {
			fr := flate.NewReader(io.MultiReader(bytes.NewReader(rawPrefix[:n]), cr))
			reader = fr
			closer = fr
		}
	default:
		return nil, cr.count, fmt.Errorf("unsupported content-encoding %q for %q", encoding, finalURL)
	}
	if closer != nil {
		defer closer.Close()
	}

	isCompressed := enc != "" && enc != "identity"
	maxOut := c.limits.MaxResponseBytes
	if isCompressed {
		maxOut = c.limits.MaxDecompressedBytes
	}

	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			if int64(out.Len())+int64(n) > maxOut {
				return nil, cr.count, &BodyTooLargeError{
					URL:        finalURL,
					Limit:      maxOut,
					Compressed: !isCompressed,
				}
			}
			out.Write(buf[:n])
			if isCompressed && int64(out.Len()) > minRatioCheckBytes {
				raw := cr.count
				if raw < 1 {
					raw = 1
				}
				if int64(out.Len()) > raw*int64(c.limits.MaxDecompressedRatio) {
					return nil, cr.count, &DecompressRatioError{
						URL:               finalURL,
						RawBytes:          cr.count,
						DecompressedBytes: int64(out.Len()),
						MaxRatio:          c.limits.MaxDecompressedRatio,
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, cr.count, fmt.Errorf("read response body for %q: %w", finalURL, err)
		}
	}

	if isCompressed && int64(out.Len()) > minRatioCheckBytes {
		raw := cr.count
		if raw < 1 {
			raw = 1
		}
		if int64(out.Len()) > raw*int64(c.limits.MaxDecompressedRatio) {
			return nil, cr.count, &DecompressRatioError{
				URL:               finalURL,
				RawBytes:          cr.count,
				DecompressedBytes: int64(out.Len()),
				MaxRatio:          c.limits.MaxDecompressedRatio,
			}
		}
	}

	return out.Bytes(), cr.count, nil
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func parseRetryAfter(header string) time.Duration {
	h := strings.TrimSpace(header)
	if h == "" {
		return 0
	}
	if secs, err := strconv.Atoi(h); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfterDelay {
			return maxRetryAfterDelay
		}
		return d
	}
	if t, err := http.ParseTime(h); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfterDelay {
			return maxRetryAfterDelay
		}
		return d
	}
	return 0
}

func (c *Client) retryDelay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	exp := c.backoffBase << attempt
	if exp > maxRetryAfterDelay {
		exp = maxRetryAfterDelay
	}
	// #nosec G404 -- non-cryptographic jitter for HTTP retry backoff
	jitter := time.Duration(rand.Int64N(int64(exp/2) + 1))
	return exp/2 + jitter
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
