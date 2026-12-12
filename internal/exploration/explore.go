package exploration

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/policy"
)

// Run performs post-freeze exploration allowed by policy (HTTP probes via stdlib).
func Run(ctx context.Context, topo *models.Topology, eng *policy.Engine, session *models.SessionState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !session.IsFrozen() {
		slog.Warn("exploration running before freeze_context; continuing in dev mode")
	}
	session.SetPhase("exploration")

	entry, err := eng.AllowTool(models.ToolHTTPX)
	if err != nil {
		slog.Info("exploration skipped", "reason", err.Error())
		return nil
	}
	_ = entry

	// Probe only, never trust: certificate checks are off so self-signed or
	// expired certs still get recorded instead of hiding the service.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // observation only
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	for _, h := range topo.Hosts() {
		if err := ctx.Err(); err != nil {
			return err
		}
		changed := false
		for i, p := range h.Ports {
			scheme := webScheme(p)
			if scheme == "" {
				continue
			}
			url := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h.IP.String(), fmt.Sprint(p.Number)))
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			_ = resp.Body.Close()
			session.Blackboard[fmt.Sprintf("http_probe_%s_%d", h.Key, p.Number)] = resp.StatusCode
			if h.Ports[i].Service == "" {
				h.Ports[i].Service = scheme
				changed = true
			}
		}
		if changed {
			topo.UpsertHost(h)
		}
	}

	slog.Info("exploration complete")
	return nil
}

// webScheme returns "http"/"https" for ports that look like web services, else "".
func webScheme(p models.Port) string {
	switch p.Service {
	case "https":
		return "https"
	case "http", "http-proxy":
		return "http"
	}
	switch p.Number {
	case 443, 4443, 8443:
		return "https"
	case 80, 8000, 8008, 8080, 8081, 8888:
		return "http"
	}
	return ""
}
