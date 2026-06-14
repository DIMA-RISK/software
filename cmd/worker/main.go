package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	_ "github.com/lib/pq"
)

// ── Config ────────────────────────────────────────────────────────────────────

type config struct {
	// Database
	DBHost     string
	DBPort     string
	DBName     string
	DBUser     string
	DBPassword string
	DBSSLMode  string

	// Tables
	QueueTable  string
	ResultTable string

	// Worker
	PollInterval   time.Duration
	JobTimeout     time.Duration
	WorkerID       string
	BaseOutputDir  string

	// Scanner binary
	EwnafBinary string
	ScanMode    string
	Security    string
}

func loadConfig() config {
	return config{
		DBHost:        getenv("DB_HOST", "db.pojnpbxeqcxmtinihioi.supabase.co"),
		DBPort:        getenv("DB_PORT", "5432"),
		DBName:        getenv("DB_NAME", "postgres"),
		DBUser:        getenv("DB_USER", "postgres"),
		DBPassword:    getenv("DB_PASSWORD", "ZY2qw;5YB+v!df'"),
		DBSSLMode:     getenv("DB_SSLMODE", "require"),
		QueueTable:    getenv("QUEUE_TABLE", "public.software_queue"),
		ResultTable:   getenv("RESULT_TABLE", "public.fact_software_results"),
		PollInterval:  mustDuration(getenv("POLL_INTERVAL", "1s")),
		JobTimeout:    mustDuration(getenv("JOB_TIMEOUT", "30m")),
		WorkerID:      getenv("WORKER_ID", hostname()),
		BaseOutputDir: getenv("BASE_OUTPUT_DIR", "/tmp/ewnaf_jobs"),
		EwnafBinary:   getenv("EWNAF_BINARY", "./bin/ewnaf"),
		ScanMode:      getenv("SCAN_MODE", "standard"),
		Security:      getenv("SECURITY", "STRICT"),
	}
}

// ── DB helpers ────────────────────────────────────────────────────────────────

func openDB(cfg config) (*sql.DB, error) {
	dsn := fmt.Sprintf(
		"host=%s port=%s dbname=%s user=%s password=%s sslmode=%s",
		cfg.DBHost, cfg.DBPort, cfg.DBName, cfg.DBUser, cfg.DBPassword, cfg.DBSSLMode,
	)
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(5)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(10 * time.Minute)
	return db, nil
}

// ── Job ───────────────────────────────────────────────────────────────────────

type job struct {
	RowID  int64
	JobID  int64
	OrgUID int64
	OrgIP  string
}

func claimNextJob(ctx context.Context, db *sql.DB, table string) (*job, error) {
	query := fmt.Sprintf(`
		WITH next_job AS (
			SELECT id
			FROM %s
			WHERE status = 'queued'
			ORDER BY created_at ASC
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE %s j
		SET status = 'running'
		FROM next_job
		WHERE j.id = next_job.id
		RETURNING j.id, j.job_id, j.org_uid, j.org_ip
	`, table, table)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, query)
	var j job
	var orgIP sql.NullString
	if err := row.Scan(&j.RowID, &j.JobID, &j.OrgUID, &orgIP); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	j.OrgIP = orgIP.String

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &j, nil
}

func updateStatus(ctx context.Context, db *sql.DB, table string, rowID int64, status string) error {
	_, err := db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET status = $1 WHERE id = $2`, table),
		status, rowID,
	)
	return err
}

func upsertResult(ctx context.Context, db *sql.DB, table string, j *job, reportData map[string]interface{}) error {
	payload, err := json.Marshal(reportData)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, fmt.Sprintf(`
		INSERT INTO %s (org_uid, job_id, results)
		VALUES ($1, $2, $3::jsonb)
		ON CONFLICT (job_id)
		DO UPDATE SET
			org_uid    = EXCLUDED.org_uid,
			results    = EXCLUDED.results,
			created_at = NOW()
	`, table),
		j.OrgUID, j.JobID, string(payload),
	)
	return err
}

// ── Scanner ───────────────────────────────────────────────────────────────────

func runScanner(ctx context.Context, cfg config, j *job) (map[string]interface{}, error) {
	jobDir := filepath.Join(cfg.BaseOutputDir, fmt.Sprintf("job_%d", j.JobID))

	// Clean previous run
	_ = os.RemoveAll(jobDir)
	if err := os.MkdirAll(jobDir, 0o755); err != nil {
		return nil, fmt.Errorf("create job dir: %w", err)
	}

	// Use org_uid as client identifier so filenames are stable
	clientID := fmt.Sprintf("org_%d", j.OrgUID)

	args := []string{
		"--client", clientID,
		"--subnets", j.OrgIP,
		"--output", jobDir,
		"--mode", cfg.ScanMode,
		"--security", cfg.Security,
	}

	slog.Info("invoking ewnaf scanner",
		"job_id", j.JobID,
		"org_uid", j.OrgUID,
		"org_ip", j.OrgIP,
		"output", jobDir,
	)

	jobCtx, cancel := context.WithTimeout(ctx, cfg.JobTimeout)
	defer cancel()

	cmd := exec.CommandContext(jobCtx, cfg.EwnafBinary, args...)
	cmd.Env = append(os.Environ(),
		fmt.Sprintf("JOB_ID=%d", j.JobID),
		fmt.Sprintf("ORG_UID=%d", j.OrgUID),
		fmt.Sprintf("ORG_IP=%s", j.OrgIP),
		fmt.Sprintf("WORKER_ID=%s", cfg.WorkerID),
	)

	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		slog.Info("scanner output", "job_id", j.JobID, "output", string(out[:min(len(out), 2000)]))
	}
	if err != nil {
		return nil, fmt.Errorf("scanner failed: %w", err)
	}

	// Find the JSON report
	pattern := filepath.Join(jobDir, "reports", fmt.Sprintf("ewnaf-%s-*.json", clientID))
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return nil, fmt.Errorf("no JSON report found under %s", jobDir)
	}

	// Take the most recent match
	reportPath := matches[len(matches)-1]
	slog.Info("reading report", "path", reportPath)

	data, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}

	var report map[string]interface{}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse report JSON: %w", err)
	}
	return report, nil
}

// ── Job processor ─────────────────────────────────────────────────────────────

func processJob(ctx context.Context, db *sql.DB, cfg config, j *job) {
	slog.Info("processing job", "row_id", j.RowID, "job_id", j.JobID, "org_uid", j.OrgUID, "org_ip", j.OrgIP)

	report, err := runScanner(ctx, cfg, j)
	if err != nil {
		slog.Error("scanner error", "job_id", j.JobID, "error", err)
		if statusErr := updateStatus(ctx, db, cfg.QueueTable, j.RowID, "failed"); statusErr != nil {
			slog.Error("failed to update status", "error", statusErr)
		}
		return
	}

	if err := upsertResult(ctx, db, cfg.ResultTable, j, report); err != nil {
		slog.Error("failed to upsert result", "job_id", j.JobID, "error", err)
		if statusErr := updateStatus(ctx, db, cfg.QueueTable, j.RowID, "failed"); statusErr != nil {
			slog.Error("failed to update status", "error", statusErr)
		}
		return
	}

	if err := updateStatus(ctx, db, cfg.QueueTable, j.RowID, "done"); err != nil {
		slog.Error("failed to update status to done", "job_id", j.JobID, "error", err)
		return
	}

	slog.Info("job complete", "row_id", j.RowID, "job_id", j.JobID)
}

// ── Main loop ─────────────────────────────────────────────────────────────────

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	cfg := loadConfig()

	slog.Info("worker starting",
		"worker_id", cfg.WorkerID,
		"queue", cfg.QueueTable,
		"result_table", cfg.ResultTable,
		"poll_interval", cfg.PollInterval,
		"binary", cfg.EwnafBinary,
	)

	if err := os.MkdirAll(cfg.BaseOutputDir, 0o755); err != nil {
		slog.Error("failed to create base output dir", "error", err)
		os.Exit(1)
	}

	db, err := openDB(cfg)
	if err != nil {
		slog.Error("failed to open DB", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	// Verify connection
	if err := db.Ping(); err != nil {
		slog.Error("DB ping failed", "error", err)
		os.Exit(1)
	}
	slog.Info("connected to database")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("worker shutting down")
			return
		case <-ticker.C:
			j, err := claimNextJob(ctx, db, cfg.QueueTable)
			if err != nil {
				slog.Error("claim job error", "error", err)
				continue
			}
			if j == nil {
				continue // nothing queued
			}
			processJob(ctx, db, cfg, j)
		}
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func mustDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		panic(fmt.Sprintf("invalid duration %q: %v", s, err))
	}
	return d
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "worker"
	}
	return h
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
