package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	_ "github.com/lib/pq"
)

// ── Config ────────────────────────────────────────────────────────────────────

type config struct {
	// Database. No secret defaults: DB_HOST and DB_PASSWORD must come from the
	// environment (a hardcoded superuser password used to live here).
	DBHost     string
	DBPort     string
	DBName     string
	DBUser     string
	DBPassword string
	DBSSLMode  string

	// Tables
	QueueTable     string
	ResultTable    string
	HeartbeatTable string

	// Worker
	PollInterval   time.Duration
	JobTimeout     time.Duration
	StaleAfter     time.Duration // a "running" job older than this is assumed orphaned
	MaxAttempts    int           // tries per job before it is marked failed
	HeartbeatEvery time.Duration
	BacklogWarn    int // warn when more than this many jobs are queued
	WorkerID       string
	BaseOutputDir  string

	// Scanner binary
	EwnafBinary string
	ScanMode    string
	Security    string

	// Internal ranges the scanner may target anyway (its own test lab).
	AllowedPrivate    []*net.IPNet
	allowedPrivateErr error
}

func loadConfig() config {
	jobTimeout := mustDuration(getenv("JOB_TIMEOUT", "30m"))
	cfg := config{
		DBHost:         os.Getenv("DB_HOST"),
		DBPort:         getenv("DB_PORT", "5432"),
		DBName:         getenv("DB_NAME", "postgres"),
		DBUser:         getenv("DB_USER", "ewnaf_worker"),
		DBPassword:     os.Getenv("DB_PASSWORD"),
		DBSSLMode:      getenv("DB_SSLMODE", "require"),
		QueueTable:     getenv("QUEUE_TABLE", "public.software_queue"),
		ResultTable:    getenv("RESULT_TABLE", "public.fact_software_results"),
		HeartbeatTable: getenv("HEARTBEAT_TABLE", "public.worker_heartbeats"),
		PollInterval:   mustDuration(getenv("POLL_INTERVAL", "2s")),
		JobTimeout:     jobTimeout,
		StaleAfter:     mustDuration(getenv("STALE_AFTER", (jobTimeout + 10*time.Minute).String())),
		MaxAttempts:    mustInt(getenv("MAX_ATTEMPTS", "3")),
		HeartbeatEvery: mustDuration(getenv("HEARTBEAT_EVERY", "30s")),
		BacklogWarn:    mustInt(getenv("BACKLOG_WARN", "10")),
		WorkerID:       getenv("WORKER_ID", hostname()),
		BaseOutputDir:  getenv("BASE_OUTPUT_DIR", "/tmp/ewnaf_jobs"),
		EwnafBinary:    getenv("EWNAF_BINARY", "./bin/ewnaf"),
		ScanMode:       getenv("SCAN_MODE", "standard"),
		Security:       getenv("SECURITY", "STRICT"),
	}
	cfg.AllowedPrivate, cfg.allowedPrivateErr = parseAllowed(os.Getenv("ALLOWED_PRIVATE_TARGETS"))
	return cfg
}

// validateConfig refuses to start with missing secrets or unsafe timings.
func validateConfig(cfg config) error {
	var errs []error
	if cfg.DBHost == "" {
		errs = append(errs, errors.New("DB_HOST is required"))
	}
	if cfg.DBPassword == "" {
		errs = append(errs, errors.New("DB_PASSWORD is required (set it in the environment, never in code)"))
	}
	if cfg.allowedPrivateErr != nil {
		errs = append(errs, cfg.allowedPrivateErr)
	}
	if cfg.MaxAttempts < 1 {
		errs = append(errs, errors.New("MAX_ATTEMPTS must be >= 1"))
	}
	if cfg.StaleAfter <= cfg.JobTimeout {
		errs = append(errs, fmt.Errorf("STALE_AFTER (%s) must be longer than JOB_TIMEOUT (%s), or live jobs get re-queued",
			cfg.StaleAfter, cfg.JobTimeout))
	}
	return errors.Join(errs...)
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
	RowID    int64
	JobID    int64
	OrgUID   int64
	OrgIP    string
	Attempts int
}

func claimNextJob(ctx context.Context, db *sql.DB, table, workerID string) (*job, error) {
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
		SET status     = 'running',
		    attempts   = COALESCE(j.attempts, 0) + 1,
		    claimed_at = NOW(),
		    claimed_by = $1
		FROM next_job
		WHERE j.id = next_job.id
		RETURNING j.id, j.job_id, j.org_uid, j.org_ip, j.attempts
	`, table, table)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, query, workerID)
	var j job
	var orgIP sql.NullString
	if err := row.Scan(&j.RowID, &j.JobID, &j.OrgUID, &orgIP, &j.Attempts); err != nil {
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

// reclaimStale puts orphaned "running" jobs (worker crashed or was killed) back
// in the queue, or marks them failed once they have used up their attempts.
func reclaimStale(ctx context.Context, db *sql.DB, table string, staleAfter time.Duration, maxAttempts int) (int64, error) {
	res, err := db.ExecContext(ctx, fmt.Sprintf(`
		UPDATE %s
		SET status     = CASE WHEN COALESCE(attempts, 0) >= $2 THEN 'failed' ELSE 'queued' END,
		    claimed_by = NULL,
		    last_error = 'reclaimed: worker stopped responding (stale for > ' || $1::text || 's)'
		WHERE status = 'running'
		  AND claimed_at < NOW() - make_interval(secs => $1)
	`, table), int64(staleAfter.Seconds()), maxAttempts)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// finalStatus decides what goes back into the queue: a failure is retried
// (queued again) until the job has used MaxAttempts.
func finalStatus(status string, attempts, maxAttempts int) string {
	if status == "failed" && attempts < maxAttempts {
		return "queued"
	}
	return status
}

func finishJob(ctx context.Context, db *sql.DB, cfg config, j *job, status, lastError string) error {
	_, err := db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET status = $1, last_error = NULLIF($2, ''), claimed_by = NULL WHERE id = $3`, cfg.QueueTable),
		finalStatus(status, j.Attempts, cfg.MaxAttempts), truncate(lastError, 1000), j.RowID,
	)
	return err
}

// rejectJob marks a job failed for good (no retry): its target is invalid.
func rejectJob(ctx context.Context, db *sql.DB, cfg config, j *job, reason string) error {
	_, err := db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE %s SET status = 'failed', last_error = $1, claimed_by = NULL WHERE id = $2`, cfg.QueueTable),
		truncate(reason, 1000), j.RowID,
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

// statusForReport turns scan coverage into a queue status, so a report where
// the scanners never really ran is not presented as a clean "done".
//
//	done          every eligible scanner ran
//	done_partial  some ran, some were missing/failed/needed root
//	incomplete    none ran (or the report has no coverage section)
func statusForReport(report map[string]interface{}) (status, reason string) {
	cov, ok := report["coverage"].(map[string]interface{})
	if !ok {
		return "incomplete", "report has no coverage section"
	}
	if complete, _ := cov["complete"].(bool); complete {
		return "done", ""
	}
	ran, _ := cov["ran"].([]interface{})
	if len(ran) == 0 {
		return "incomplete", "no external scanner ran: " + summarizeCoverage(cov)
	}
	return "done_partial", "partial scanner coverage: " + summarizeCoverage(cov)
}

func summarizeCoverage(cov map[string]interface{}) string {
	parts := ""
	for _, k := range []string{"missing", "needs_root", "failed", "no_targets"} {
		if v, ok := cov[k].([]interface{}); ok && len(v) > 0 {
			b, _ := json.Marshal(v)
			parts += fmt.Sprintf("%s=%s ", k, b)
		}
	}
	if parts == "" {
		return "unknown"
	}
	return parts[:len(parts)-1]
}

// ── Heartbeat & monitoring ────────────────────────────────────────────────────

type workerState struct {
	currentJob atomic.Int64 // job_id being processed, 0 when idle
	jobsDone   atomic.Int64
}

func heartbeat(ctx context.Context, db *sql.DB, cfg config, st *workerState) error {
	var current sql.NullInt64
	if v := st.currentJob.Load(); v != 0 {
		current = sql.NullInt64{Int64: v, Valid: true}
	}
	_, err := db.ExecContext(ctx, fmt.Sprintf(`
		INSERT INTO %s (worker_id, last_seen, current_job_id, jobs_done, started_at)
		VALUES ($1, NOW(), $2, $3, NOW())
		ON CONFLICT (worker_id) DO UPDATE SET
			last_seen      = NOW(),
			current_job_id = EXCLUDED.current_job_id,
			jobs_done      = EXCLUDED.jobs_done
	`, cfg.HeartbeatTable), cfg.WorkerID, current, st.jobsDone.Load())
	return err
}

func queuedBacklog(ctx context.Context, db *sql.DB, table string) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE status = 'queued'`, table)).Scan(&n)
	return n, err
}

// maintenance runs beside the job loop: heartbeat, stale-job recovery and a
// backlog warning, so a long scan never blocks them.
func maintenance(ctx context.Context, db *sql.DB, cfg config, st *workerState) {
	tick := func() {
		if err := heartbeat(ctx, db, cfg, st); err != nil {
			slog.Error("heartbeat failed", "error", err)
		}
		if n, err := reclaimStale(ctx, db, cfg.QueueTable, cfg.StaleAfter, cfg.MaxAttempts); err != nil {
			slog.Error("stale-job reclaim failed", "error", err)
		} else if n > 0 {
			slog.Warn("reclaimed stale jobs", "count", n)
		}
		if n, err := queuedBacklog(ctx, db, cfg.QueueTable); err != nil {
			slog.Error("backlog check failed", "error", err)
		} else if n > cfg.BacklogWarn {
			slog.Warn("scan queue backlog", "queued", n, "threshold", cfg.BacklogWarn)
		}
	}
	tick()
	t := time.NewTicker(cfg.HeartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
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
		"attempt", j.Attempts,
	)

	jobCtx, cancel := context.WithTimeout(ctx, cfg.JobTimeout)
	defer cancel()

	cmd := exec.CommandContext(jobCtx, cfg.EwnafBinary, args...)
	// The scanner must never see the worker's DB credentials.
	cmd.Env = append(withoutEnv(os.Environ(), "DB_PASSWORD", "DB_USER", "DB_HOST"),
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

func processJob(ctx context.Context, db *sql.DB, cfg config, j *job, st *workerState) {
	st.currentJob.Store(j.JobID)
	defer st.currentJob.Store(0)
	slog.Info("processing job", "row_id", j.RowID, "job_id", j.JobID, "org_uid", j.OrgUID,
		"org_ip", j.OrgIP, "attempt", j.Attempts, "max_attempts", cfg.MaxAttempts)

	target, err := validateTarget(j.OrgIP, cfg.AllowedPrivate)
	if err != nil {
		slog.Warn("job rejected: invalid target", "row_id", j.RowID, "job_id", j.JobID, "error", err)
		if statusErr := rejectJob(ctx, db, cfg, j, err.Error()); statusErr != nil {
			slog.Error("failed to update status", "error", statusErr)
		}
		return
	}
	j.OrgIP = target

	report, err := runScanner(ctx, cfg, j)
	if err != nil {
		slog.Error("scanner error", "job_id", j.JobID, "attempt", j.Attempts, "error", err)
		if statusErr := finishJob(ctx, db, cfg, j, "failed", err.Error()); statusErr != nil {
			slog.Error("failed to update status", "error", statusErr)
		}
		return
	}

	if err := upsertResult(ctx, db, cfg.ResultTable, j, report); err != nil {
		slog.Error("failed to upsert result", "job_id", j.JobID, "error", err)
		if statusErr := finishJob(ctx, db, cfg, j, "failed", "upsert result: "+err.Error()); statusErr != nil {
			slog.Error("failed to update status", "error", statusErr)
		}
		return
	}

	status, reason := statusForReport(report)
	if status != "done" {
		slog.Warn("scan finished with reduced coverage", "job_id", j.JobID, "status", status, "reason", reason)
	}
	if err := finishJob(ctx, db, cfg, j, status, reason); err != nil {
		slog.Error("failed to update final status", "job_id", j.JobID, "error", err)
		return
	}
	st.jobsDone.Add(1)
	slog.Info("job complete", "row_id", j.RowID, "job_id", j.JobID, "status", status)
}

// ── Main loop ─────────────────────────────────────────────────────────────────

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	cfg := loadConfig()
	if err := validateConfig(cfg); err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(2)
	}

	slog.Info("worker starting",
		"worker_id", cfg.WorkerID,
		"db_user", cfg.DBUser,
		"queue", cfg.QueueTable,
		"result_table", cfg.ResultTable,
		"poll_interval", cfg.PollInterval,
		"job_timeout", cfg.JobTimeout,
		"stale_after", cfg.StaleAfter,
		"max_attempts", cfg.MaxAttempts,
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

	st := &workerState{}
	go maintenance(ctx, db, cfg, st)

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("worker shutting down")
			return
		case <-ticker.C:
			j, err := claimNextJob(ctx, db, cfg.QueueTable, cfg.WorkerID)
			if err != nil {
				slog.Error("claim job error", "error", err)
				continue
			}
			if j == nil {
				continue // nothing queued
			}
			processJob(ctx, db, cfg, j, st)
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

func mustInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(fmt.Sprintf("invalid integer %q: %v", s, err))
	}
	return n
}

func hostname() string {
	h, _ := os.Hostname()
	if h == "" {
		return "worker"
	}
	return h
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// withoutEnv returns a copy of env without the given keys.
func withoutEnv(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		drop := false
		for _, k := range keys {
			if len(kv) > len(k) && kv[:len(k)+1] == k+"=" {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}
