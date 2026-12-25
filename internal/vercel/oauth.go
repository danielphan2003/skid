package vercel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Endpoints holds Vercel OAuth and metadata URLs (overridable in tests).
type Endpoints struct {
	Issuer        string
	ClientID      string
	GatewayURL    string
	DeviceAuthURL string
	TokenURL      string
	TeamsURL      string
	UserInfoURL   string
}

// DefaultEndpoints returns Vercel's production endpoints with optional env overrides.
func DefaultEndpoints() Endpoints {
	clientID := strings.TrimSpace(os.Getenv(ClientIDEnv))
	if clientID == "" {
		clientID = DefaultClientID
	}
	return Endpoints{
		Issuer:        DefaultIssuer,
		ClientID:      clientID,
		GatewayURL:    DefaultGatewayURL,
		DeviceAuthURL: DefaultDeviceAuthURL,
		TokenURL:      DefaultTokenURL,
		TeamsURL:      DefaultTeamsURL,
		UserInfoURL:   DefaultUserInfoURL,
	}
}

// DeviceAuth represents Vercel's OAuth 2.0 Device Authorization response.
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Team represents one Vercel team returned by /v2/teams.
type Team struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name,omitempty"`
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	Scope            string `json:"scope"`
	ExpiresIn        int64  `json:"expires_in"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

// StartDeviceFlow initiates Vercel's OAuth 2.0 device authorization flow.
func StartDeviceFlow(ctx context.Context, client *http.Client, ep Endpoints) (*DeviceAuth, error) {
	form := url.Values{
		"client_id": {ep.ClientID},
		"scope":     {DefaultScope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.DeviceAuthURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vercel: device auth request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vercel: device auth HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out DeviceAuth
	if err = json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("vercel: decode device auth response: %w", err)
	}
	if out.DeviceCode == "" || out.UserCode == "" || out.VerificationURI == "" {
		return nil, errors.New("vercel: incomplete device auth response")
	}
	if out.Interval <= 0 {
		out.Interval = 5
	}
	if out.ExpiresIn <= 0 {
		out.ExpiresIn = 600
	}
	return &out, nil
}

// PollDeviceToken polls Vercel's token endpoint until the user approves,
// denies, or the device code expires.
func PollDeviceToken(ctx context.Context, client *http.Client, ep Endpoints, device *DeviceAuth, now func() time.Time) (*Credential, error) {
	interval := time.Duration(device.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := now().Add(time.Duration(device.ExpiresIn) * time.Second)
	for {
		if now().After(deadline) {
			return nil, errors.New("vercel: device authorization expired")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}

		tok, status, err := exchangeToken(ctx, client, ep.TokenURL, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {device.DeviceCode},
			"client_id":   {ep.ClientID},
		})
		if err != nil {
			return nil, err
		}
		if status >= 200 && status < 300 && tok.AccessToken != "" {
			cred := &Credential{
				Version:      2,
				Issuer:       ep.Issuer,
				ClientID:     ep.ClientID,
				AccessToken:  tok.AccessToken,
				RefreshToken: tok.RefreshToken,
				Scope:        firstNonEmpty(tok.Scope, DefaultScope),
				TokenType:    firstNonEmpty(tok.TokenType, "Bearer"),
			}
			if tok.ExpiresIn > 0 {
				cred.ExpiresAtMS = now().Add(time.Duration(tok.ExpiresIn) * time.Second).UnixMilli()
			}
			return cred, nil
		}
		switch tok.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
			continue
		case "access_denied":
			return nil, errors.New("vercel: device authorization denied")
		case "expired_token":
			return nil, errors.New("vercel: device authorization expired")
		default:
			msg := firstNonEmpty(tok.ErrorDescription, tok.Error, fmt.Sprintf("HTTP %d", status))
			return nil, fmt.Errorf("vercel: token exchange failed: %s", msg)
		}
	}
}

// Refresh exchanges a refresh token for a new access token.
func Refresh(ctx context.Context, client *http.Client, ep Endpoints, existing *Credential, now func() time.Time) (*Credential, error) {
	if existing == nil || strings.TrimSpace(existing.RefreshToken) == "" {
		return nil, ErrNoRefreshToken
	}
	clientID := firstNonEmpty(existing.ClientID, ep.ClientID)
	tok, status, err := exchangeToken(ctx, client, ep.TokenURL, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {existing.RefreshToken},
		"client_id":     {clientID},
	})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 || tok.AccessToken == "" {
		msg := firstNonEmpty(tok.ErrorDescription, tok.Error, fmt.Sprintf("HTTP %d", status))
		return nil, fmt.Errorf("vercel: token refresh failed: %s", msg)
	}
	updated := *existing
	updated.ClientID = clientID
	updated.AccessToken = tok.AccessToken
	if strings.TrimSpace(tok.RefreshToken) != "" {
		updated.RefreshToken = tok.RefreshToken
	}
	if tok.TokenType != "" {
		updated.TokenType = tok.TokenType
	}
	if tok.Scope != "" {
		updated.Scope = tok.Scope
	}
	if tok.ExpiresIn > 0 {
		updated.ExpiresAtMS = now().Add(time.Duration(tok.ExpiresIn) * time.Second).UnixMilli()
	} else {
		updated.ExpiresAtMS = 0
	}
	return &updated, nil
}

func exchangeToken(ctx context.Context, client *http.Client, tokenURL string, form url.Values) (*tokenResponse, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("vercel: token request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var out tokenResponse
	if err = json.Unmarshal(body, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("vercel: decode token response (HTTP %d): %w", resp.StatusCode, err)
	}
	return &out, resp.StatusCode, nil
}

// FetchUserID reads the Vercel account subject ID via OIDC userinfo.
func FetchUserID(ctx context.Context, client *http.Client, ep Endpoints, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.UserInfoURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("vercel: userinfo HTTP %d", resp.StatusCode)
	}
	var info struct {
		Sub string `json:"sub"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return "", err
	}
	return strings.TrimSpace(info.Sub), nil
}

// FetchTeams lists teams accessible to the signed-in Vercel account.
func FetchTeams(ctx context.Context, client *http.Client, ep Endpoints, accessToken string) ([]Team, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.TeamsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vercel: teams HTTP %d", resp.StatusCode)
	}
	var out struct {
		Teams []Team `json:"teams"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Teams, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
