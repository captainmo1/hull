package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Client talks to one registry for one repository at a time. It handles
// the anonymous token dance that public registries use:
//
//  1. GET /v2/library/alpine/manifests/latest      -> 401 Unauthorized
//     WWW-Authenticate: Bearer realm="https://auth.docker.io/token",
//     service="registry.docker.io",scope="repository:library/alpine:pull"
//  2. GET https://auth.docker.io/token?service=...&scope=...  -> {"token": "..."}
//  3. GET /v2/library/alpine/manifests/latest
//     Authorization: Bearer <token>                 -> 200 OK
//
// No password is involved: the token just says "anonymous, may pull this
// repository", and it expires after a few minutes.
type Client struct {
	HTTP  *http.Client
	token string
}

// maxManifest caps how much of a manifest or config we read into memory.
// Real ones are a few KB; a hostile registry could send gigabytes.
const maxManifest = 4 << 20

// get fetches /v2/<repository><path>, authenticating on demand.
func (c *Client) get(ctx context.Context, ref Reference, path string, accept ...string) (*http.Response, error) {
	u := "https://" + ref.Registry + "/v2/" + ref.Repository + path
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		// Blobs usually answer with a redirect to a CDN. Go's client
		// follows it, and drops the Authorization header when the host
		// changes, so the token isn't leaked to the CDN.
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			challenge := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if c.token, err = c.fetchToken(ctx, challenge); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			defer resp.Body.Close()
			return nil, registryError(u, resp)
		}
		return resp, nil
	}
}

// registryError turns an error response into a readable error. Registries
// answer with {"errors":[{"code":"MANIFEST_UNKNOWN","message":"..."}]}.
func registryError(u string, resp *http.Response) error {
	var body struct {
		Errors []struct{ Code, Message string } `json:"errors"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	msg := strings.TrimSpace(string(b))
	if json.Unmarshal(b, &body) == nil && len(body.Errors) > 0 {
		msg = body.Errors[0].Code + ": " + body.Errors[0].Message
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		msg += " (Docker Hub limits anonymous pulls per IP address; wait or use another registry)"
	}
	return fmt.Errorf("GET %s: %s: %s", u, resp.Status, msg)
}

// fetchToken follows a Bearer challenge to get an anonymous token.
func (c *Client) fetchToken(ctx context.Context, challenge string) (string, error) {
	scheme, params := parseChallenge(challenge)
	if !strings.EqualFold(scheme, "Bearer") || params["realm"] == "" {
		return "", fmt.Errorf("registry wants %q authentication, and hull only does anonymous pulls", challenge)
	}
	u, err := url.Parse(params["realm"])
	if err != nil || u.Scheme != "https" {
		return "", fmt.Errorf("token realm %q is not an https URL", params["realm"])
	}
	q := u.Query()
	for _, k := range []string{"service", "scope"} {
		if params[k] != "" {
			q.Set(k, params[k])
		}
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("get token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", registryError(u.String(), resp)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"` // the OAuth2 spelling; some registries use it
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxManifest)).Decode(&tok); err != nil {
		return "", fmt.Errorf("token response: %w", err)
	}
	if tok.Token == "" {
		tok.Token = tok.AccessToken
	}
	if tok.Token == "" {
		return "", errors.New("token response had no token")
	}
	return tok.Token, nil
}

// parseChallenge parses `Bearer realm="https://...",service="x",scope="a:b:pull,push"`.
// Values are quoted and may contain commas, so it can't just split on ",".
func parseChallenge(h string) (scheme string, params map[string]string) {
	params = map[string]string{}
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	for rest = strings.TrimSpace(rest); rest != ""; {
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var value string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				break
			}
			value, rest = after[1:1+end], after[2+end:]
		} else {
			value, rest, _ = strings.Cut(after, ",")
		}
		params[key] = value
		rest = strings.TrimLeft(rest, ", ")
	}
	return scheme, params
}
