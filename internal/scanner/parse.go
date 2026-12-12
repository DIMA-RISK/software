package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
)

// ParseNaabu reads naabu -json output (one {"ip":..,"port":..} per line; plain
// "host:port" lines are accepted too) into open ports per host.
func ParseNaabu(out []byte) map[string][]models.Port {
	res := map[string][]models.Port{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var host string
		var port int
		var rec struct {
			IP   string          `json:"ip"`
			Host string          `json:"host"`
			Port json.RawMessage `json:"port"`
		}
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &rec) == nil {
			host = rec.IP
			if host == "" {
				host = rec.Host
			}
			port = naabuPort(rec.Port)
		} else if h, p, err := net.SplitHostPort(line); err == nil {
			host = h
			port, _ = strconv.Atoi(p)
		}
		if host == "" || port <= 0 || port > 65535 {
			continue
		}
		res[host] = append(res[host], models.Port{Number: port, Protocol: "tcp", State: "open"})
	}
	return res
}

// naabu has emitted the port both as a number and as {"Port":n,"Protocol":..}.
func naabuPort(raw json.RawMessage) int {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var obj struct {
		Port int `json:"Port"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.Port
	}
	return 0
}

// HTTPXRecord is the part of httpx -json output we use.
type HTTPXRecord struct {
	Host   string
	Port   int
	Scheme string
	Status int
	Title  string
	Server string
}

// ParseHTTPX reads httpx -json lines.
func ParseHTTPX(out []byte) []HTTPXRecord {
	var res []HTTPXRecord
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for sc.Scan() {
		var rec struct {
			URL        string `json:"url"`
			Host       string `json:"host"`
			Port       string `json:"port"`
			Scheme     string `json:"scheme"`
			StatusCode int    `json:"status_code"`
			Title      string `json:"title"`
			WebServer  string `json:"webserver"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		r := HTTPXRecord{Host: rec.Host, Scheme: rec.Scheme, Status: rec.StatusCode, Title: rec.Title, Server: rec.WebServer}
		r.Port, _ = strconv.Atoi(rec.Port)
		if u, err := url.Parse(rec.URL); err == nil {
			if r.Scheme == "" {
				r.Scheme = u.Scheme
			}
			if r.Port == 0 {
				r.Port, _ = strconv.Atoi(u.Port())
			}
			if r.Host == "" || net.ParseIP(r.Host) == nil {
				if ip := net.ParseIP(u.Hostname()); ip != nil {
					r.Host = ip.String()
				}
			}
		}
		if r.Port == 0 {
			if r.Scheme == "https" {
				r.Port = 443
			} else {
				r.Port = 80
			}
		}
		if r.Host != "" {
			res = append(res, r)
		}
	}
	return res
}

// ParseNuclei turns nuclei -jsonl results into findings for in-scope hosts.
func ParseNuclei(out []byte, topo *models.Topology) []models.Finding {
	var res []models.Finding
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	seq := 0
	for sc.Scan() {
		var rec struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			} `json:"info"`
			Host      string `json:"host"`
			IP        string `json:"ip"`
			MatchedAt string `json:"matched-at"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil || rec.TemplateID == "" {
			continue
		}
		key := rec.IP
		if key == "" {
			key = hostOnly(rec.Host)
		}
		if _, ok := topo.GetHost(key); !ok {
			continue
		}
		sev := strings.ToLower(rec.Info.Severity)
		switch sev {
		case "critical", "high", "medium", "low", "info":
		default:
			sev = "info"
		}
		desc := rec.Info.Name
		if rec.Info.Description != "" {
			desc += ": " + strings.TrimSpace(rec.Info.Description)
		}
		seq++
		res = append(res, models.Finding{
			ID:          fmt.Sprintf("%s-nuclei-%d-%d", key, time.Now().UnixNano(), seq),
			HostKey:     key,
			Category:    "vulnerability",
			Severity:    sev,
			Title:       rec.TemplateID,
			Description: desc,
			Evidence:    rec.MatchedAt,
			Source:      "nuclei",
			Confidence:  0.9,
			Timestamp:   time.Now().UTC(),
		})
	}
	return res
}

func hostOnly(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Host
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}
