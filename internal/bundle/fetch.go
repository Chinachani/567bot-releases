//go:build linux

package bundle

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	errSource = errors.New("请指定不含凭据、查询参数或片段的 HTTPS 归档直达地址")
	errProxy  = errors.New("请检查 BOT567_PROXY 的协议、主机、端口和凭据格式")
	errFetch  = errors.New("发行归档下载失败，请检查证书、代理、直达地址及响应长度")
)

func endpoint(raw string, proxy bool) (*url.URL, error) {
	invalid := errSource
	if proxy {
		invalid = errProxy
	}
	if len(raw) == 0 || len(raw) > 2048 || !utf8.ValidString(raw) ||
		strings.ContainsAny(raw, "?#\\") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return nil, invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") ||
		strings.Contains(u.Host, "%") || strings.ContainsAny(u.Path, "\x00\r\n\\") {
		return nil, invalid
	}
	if port := u.Port(); proxy || port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port || net.JoinHostPort(u.Hostname(), port) != u.Host {
			return nil, invalid
		}
	}
	if !proxy {
		if u.Scheme != "https" || u.User != nil {
			return nil, invalid
		}
		return u, nil
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, invalid
	}
	if u.RawPath != "" || u.Path != "" && u.Path != "/" {
		return nil, invalid
	}
	if u.User != nil {
		user := u.User.Username()
		pass, ok := u.User.Password()
		if !ok || user == "" || pass == "" || len(user) > 255 || len(pass) > 255 ||
			strings.Contains(user, ":") || strings.ContainsFunc(user+pass, unicode.IsControl) || !utf8.ValidString(user+pass) {
			return nil, invalid
		}
	}
	return u, nil
}

// Fetch accepts a single operator-supplied HTTPS URL. No redirect, ambient
// proxy, account secret or untrusted response body reaches an error message.
func Fetch(ctx context.Context, source, store, version, arch string, pub ed25519.PublicKey, expected string, proxy *string) (Receipt, error) {
	u, err := endpoint(source, false)
	if err != nil {
		return Receipt{}, err
	}
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableCompression:     true,
		DisableKeepAlives:      true,
	}
	if proxy != nil {
		p, err := endpoint(*proxy, true)
		if err != nil {
			return Receipt{}, err
		}
		transport.Proxy = http.ProxyURL(p)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return receive(ctx, store, version, arch, pub, expected, func() (io.ReadCloser, error) {
		return requestArchive(ctx, client, u.String())
	})
}

func requestArchive(ctx context.Context, client *http.Client, source string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, errSource
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errFetch
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength == 0 || resp.ContentLength > maxArchive ||
		resp.Uncompressed || len(resp.Header.Values("Content-Range")) > 0 {
		resp.Body.Close()
		return nil, errFetch
	}
	for _, value := range resp.Header.Values("Content-Encoding") {
		if !strings.EqualFold(value, "identity") {
			resp.Body.Close()
			return nil, errFetch
		}
	}
	return resp.Body, nil
}
