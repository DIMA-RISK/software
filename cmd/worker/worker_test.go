package main

import (
	"strings"
	"testing"
	"time"
)

func TestValidateConfigRequiresSecretsFromEnv(t *testing.T) {
	cfg := config{MaxAttempts: 3, JobTimeout: 30 * time.Minute, StaleAfter: 40 * time.Minute}
	err := validateConfig(cfg)
	if err == nil {
		t.Fatal("missing DB_HOST/DB_PASSWORD must be rejected")
	}
	for _, want := range []string{"DB_HOST", "DB_PASSWORD"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %s: %v", want, err)
		}
	}
	cfg.DBHost, cfg.DBPassword = "db.example", "s3cret"
	if err := validateConfig(cfg); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateConfigStaleMustExceedJobTimeout(t *testing.T) {
	cfg := config{DBHost: "h", DBPassword: "p", MaxAttempts: 3, JobTimeout: 30 * time.Minute, StaleAfter: 30 * time.Minute}
	if err := validateConfig(cfg); err == nil || !strings.Contains(err.Error(), "STALE_AFTER") {
		t.Fatalf("stale window <= job timeout must be rejected, got %v", err)
	}
}

func TestLoadConfigHasNoSecretDefaults(t *testing.T) {
	t.Setenv("DB_HOST", "")
	t.Setenv("DB_PASSWORD", "")
	cfg := loadConfig()
	if cfg.DBPassword != "" || cfg.DBHost != "" {
		t.Fatal("DB_HOST/DB_PASSWORD must not have built-in defaults")
	}
	if cfg.DBUser != "ewnaf_worker" {
		t.Fatalf("default DB user should be the least-privilege role, got %q", cfg.DBUser)
	}
	if cfg.StaleAfter <= cfg.JobTimeout {
		t.Fatalf("default stale window %s must exceed job timeout %s", cfg.StaleAfter, cfg.JobTimeout)
	}
}

func TestFinalStatusRetriesUntilMaxAttempts(t *testing.T) {
	cases := []struct {
		status   string
		attempts int
		want     string
	}{
		{"failed", 1, "queued"},
		{"failed", 2, "queued"},
		{"failed", 3, "failed"},
		{"done", 1, "done"},
		{"incomplete", 1, "incomplete"},
	}
	for _, c := range cases {
		if got := finalStatus(c.status, c.attempts, 3); got != c.want {
			t.Errorf("finalStatus(%s, %d) = %s, want %s", c.status, c.attempts, got, c.want)
		}
	}
}

func TestStatusForReport(t *testing.T) {
	cov := func(complete bool, ran ...interface{}) map[string]interface{} {
		return map[string]interface{}{"coverage": map[string]interface{}{
			"complete": complete, "ran": ran, "missing": []interface{}{"nuclei"},
		}}
	}
	if s, _ := statusForReport(cov(true, "naabu", "httpx")); s != "done" {
		t.Errorf("complete coverage -> done, got %s", s)
	}
	if s, why := statusForReport(cov(false, "naabu")); s != "done_partial" || !strings.Contains(why, "nuclei") {
		t.Errorf("partial coverage -> done_partial with reason, got %s %q", s, why)
	}
	if s, _ := statusForReport(cov(false)); s != "incomplete" {
		t.Errorf("nothing ran -> incomplete, got %s", s)
	}
	if s, _ := statusForReport(map[string]interface{}{}); s != "incomplete" {
		t.Errorf("no coverage section -> incomplete, got %s", s)
	}
}

func TestScannerNeverSeesDBCredentials(t *testing.T) {
	env := []string{"PATH=/bin", "DB_PASSWORD=x", "DB_USER=y", "DB_HOST=z", "DB_HOSTNAME_EXTRA=keep"}
	got := withoutEnv(env, "DB_PASSWORD", "DB_USER", "DB_HOST")
	joined := strings.Join(got, ",")
	for _, bad := range []string{"DB_PASSWORD=", "DB_USER=", "DB_HOST="} {
		if strings.Contains(joined, bad) {
			t.Errorf("%s leaked to the scanner env: %v", bad, got)
		}
	}
	if !strings.Contains(joined, "DB_HOSTNAME_EXTRA=keep") || !strings.Contains(joined, "PATH=/bin") {
		t.Errorf("unrelated vars must be kept: %v", got)
	}
	if len(env) != 5 {
		t.Error("input slice must not be modified")
	}
}
