package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// ScanRecord 扫描记录
type ScanRecord struct {
	ID          int64     `json:"ID"`
	ProjectName string    `json:"ProjectName"`
	StartTime   time.Time `json:"StartTime"`
	EndTime     time.Time `json:"EndTime"`
	Targets     string    `json:"Targets"`
	Status      string    `json:"Status"`
	TotalHost   int       `json:"TotalHost"`
	TotalPort   int       `json:"TotalPort"`
	TotalVuln   int       `json:"TotalVuln"`
	Config      string    `json:"Config,omitempty"`
}

func (r *ScanRecord) MarshalJSON() ([]byte, error) {
	type scanRecord struct {
		ID          int64      `json:"ID"`
		ProjectName string     `json:"ProjectName"`
		StartTime   time.Time  `json:"StartTime"`
		EndTime     *time.Time `json:"EndTime"`
		Targets     string     `json:"Targets"`
		Status      string     `json:"Status"`
		TotalHost   int        `json:"TotalHost"`
		TotalPort   int        `json:"TotalPort"`
		TotalVuln   int        `json:"TotalVuln"`
		Config      string     `json:"Config,omitempty"`
	}
	out := scanRecord{
		ID:          r.ID,
		ProjectName: r.ProjectName,
		StartTime:   r.StartTime,
		Targets:     r.Targets,
		Status:      r.Status,
		TotalHost:   r.TotalHost,
		TotalPort:   r.TotalPort,
		TotalVuln:   r.TotalVuln,
		Config:      r.Config,
	}
	if !r.EndTime.IsZero() {
		out.EndTime = &r.EndTime
	}
	return json.Marshal(out)
}

// HostRecord 主机资产记录
type HostRecord struct {
	ID        int64     `json:"ID"`
	ScanID    int64     `json:"ScanID"`
	Host      string    `json:"Host"`
	Ports     string    `json:"Ports"`
	Services  string    `json:"Services"`
	OS        string    `json:"OS"`
	RiskScore float64   `json:"RiskScore"`
	FirstSeen time.Time `json:"FirstSeen"`
	LastSeen  time.Time `json:"LastSeen"`
}

// VulnRecord 漏洞记录
type VulnRecord struct {
	ID       int64     `json:"ID"`
	ScanID   int64     `json:"ScanID"`
	Host     string    `json:"Host"`
	Port     int       `json:"Port"`
	Service  string    `json:"Service"`
	Type     string    `json:"Type"`
	Severity float64   `json:"Severity"`
	Detail   string    `json:"Detail"`
	Time     time.Time `json:"Time"`
}

// CheckpointRecord 扫描断点记录
type CheckpointRecord struct {
	ID            int64
	ScanID        int64
	Stage         string
	CompletedWork string // JSON: 已完成的目标列表
	PendingWork   string // JSON: 待完成的目标列表
	State         string // JSON: 阶段状态数据
	CreatedAt     time.Time
}

type ProgressRecord struct {
	ScanID     int64     `json:"scan_id"`
	Stage      string    `json:"stage"`
	Status     string    `json:"status"`
	Total      int64     `json:"total"`
	Completed  int64     `json:"completed"`
	OpenPorts  int64     `json:"open_ports"`
	Errors     int64     `json:"errors"`
	Timeouts   int64     `json:"timeouts"`
	Batch      int       `json:"batch"`
	TotalBatch int       `json:"total_batch"`
	Workers    int       `json:"workers"`
	Message    string    `json:"message"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type LogRecord struct {
	ID        int64     `json:"id"`
	ScanID    int64     `json:"scan_id"`
	Time      time.Time `json:"time"`
	Level     string    `json:"level"`
	Stage     string    `json:"stage"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// DB 扫描数据持久化存储
type DB struct {
	db            *sql.DB
	writeDisabled atomic.Bool // 写入降级标志：锁等待超阈值后禁用写入
	lockFailCount atomic.Int64
	maxLockFails  int64 // 超过此阈值后禁用写入
}

// Open 打开或创建数据库
func Open(dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	// 优化连接池：限制打开连接数避免锁竞争
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	store := &DB{
		db:           db,
		maxLockFails: 50, // 连续 50 次锁失败后降级
	}
	if err := store.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	return store, nil
}

func (s *DB) migrate() error {
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS scans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_name TEXT,
			start_time DATETIME NOT NULL,
			end_time DATETIME,
			targets TEXT,
			status TEXT NOT NULL DEFAULT 'running',
			total_host INTEGER DEFAULT 0,
			total_port INTEGER DEFAULT 0,
			total_vuln INTEGER DEFAULT 0,
			config TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			scan_id INTEGER NOT NULL,
			host TEXT NOT NULL,
			ports TEXT,
			services TEXT,
			os TEXT,
			risk_score REAL DEFAULT 0,
			first_seen DATETIME NOT NULL,
			last_seen DATETIME NOT NULL,
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE TABLE IF NOT EXISTS vulns (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			scan_id INTEGER NOT NULL,
			host TEXT NOT NULL,
			port INTEGER,
			service TEXT,
			type TEXT,
			severity REAL DEFAULT 0,
			detail TEXT,
			time DATETIME NOT NULL,
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE TABLE IF NOT EXISTS services (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			scan_id INTEGER NOT NULL,
			host TEXT NOT NULL,
			port INTEGER NOT NULL,
			service TEXT,
			version TEXT,
			title TEXT,
			server TEXT,
			status TEXT,
			url TEXT,
			fingerprints TEXT,
			fingerprint_hits TEXT,
			fingerprint_categories TEXT,
			favicon_mmh3 TEXT,
			favicon_md5 TEXT,
			time DATETIME NOT NULL,
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE TABLE IF NOT EXISTS checkpoints (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			scan_id INTEGER NOT NULL,
			stage TEXT NOT NULL,
			completed_work TEXT,
			pending_work TEXT,
			state TEXT,
			created_at DATETIME NOT NULL,
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE TABLE IF NOT EXISTS scan_progress (
			scan_id INTEGER NOT NULL,
			stage TEXT NOT NULL,
			status TEXT NOT NULL,
			total INTEGER DEFAULT 0,
			completed INTEGER DEFAULT 0,
			open_ports INTEGER DEFAULT 0,
			errors INTEGER DEFAULT 0,
			timeouts INTEGER DEFAULT 0,
			batch INTEGER DEFAULT 0,
			total_batch INTEGER DEFAULT 0,
			workers INTEGER DEFAULT 0,
			message TEXT,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (scan_id, stage),
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE TABLE IF NOT EXISTS scan_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			scan_id INTEGER NOT NULL,
			time DATETIME NOT NULL,
			level TEXT,
			stage TEXT,
			message TEXT,
			created_at DATETIME NOT NULL,
			FOREIGN KEY (scan_id) REFERENCES scans(id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_scan ON hosts(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_hosts_host ON hosts(host)`,
		`CREATE INDEX IF NOT EXISTS idx_services_scan ON services(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_services_host_port ON services(host, port)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulns(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_host ON vulns(host)`,
		`CREATE INDEX IF NOT EXISTS idx_checkpoints_scan ON checkpoints(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_logs_scan ON scan_logs(scan_id, id)`,
	}

	for _, m := range migrations {
		if _, err := s.db.Exec(m); err != nil {
			return fmt.Errorf("exec %q: %w", m[:50], err)
		}
	}
	if err := s.ensureColumn("scans", "project_name", "TEXT"); err != nil {
		return err
	}
	return nil
}

func (s *DB) ensureColumn(table, column, typ string) error {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, typ))
	return err
}

func (s *DB) UpsertProgress(p *ProgressRecord) error {
	if p == nil || p.ScanID <= 0 || p.Stage == "" {
		return nil
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = time.Now()
	}
	_, err := s.db.Exec(
		`INSERT INTO scan_progress
		(scan_id, stage, status, total, completed, open_ports, errors, timeouts, batch, total_batch, workers, message, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(scan_id, stage) DO UPDATE SET
			status=excluded.status,
			total=excluded.total,
			completed=excluded.completed,
			open_ports=excluded.open_ports,
			errors=excluded.errors,
			timeouts=excluded.timeouts,
			batch=excluded.batch,
			total_batch=excluded.total_batch,
			workers=excluded.workers,
			message=excluded.message,
			updated_at=excluded.updated_at`,
		p.ScanID, p.Stage, p.Status, p.Total, p.Completed, p.OpenPorts, p.Errors,
		p.Timeouts, p.Batch, p.TotalBatch, p.Workers, p.Message, p.UpdatedAt,
	)
	return err
}

func (s *DB) GetProgress(scanID int64) ([]*ProgressRecord, error) {
	rows, err := s.db.Query(
		`SELECT scan_id, stage, status, total, completed, open_ports, errors, timeouts, batch, total_batch, workers, COALESCE(message,''), updated_at
		FROM scan_progress WHERE scan_id=? ORDER BY updated_at DESC`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*ProgressRecord
	for rows.Next() {
		p := &ProgressRecord{}
		if err := rows.Scan(&p.ScanID, &p.Stage, &p.Status, &p.Total, &p.Completed,
			&p.OpenPorts, &p.Errors, &p.Timeouts, &p.Batch, &p.TotalBatch,
			&p.Workers, &p.Message, &p.UpdatedAt); err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *DB) AddLog(scanID int64, level, stage, message string) error {
	if scanID <= 0 || message == "" {
		return nil
	}
	now := time.Now()
	_, err := s.db.Exec(
		`INSERT INTO scan_logs (scan_id, time, level, stage, message, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		scanID, now, level, stage, message, now,
	)
	return err
}

func (s *DB) GetLogs(scanID int64, afterID int64, limit int) ([]*LogRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.Query(
		`SELECT id, scan_id, time, COALESCE(level,''), COALESCE(stage,''), COALESCE(message,''), created_at
		FROM scan_logs WHERE scan_id=? AND id>? ORDER BY id ASC LIMIT ?`,
		scanID, afterID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*LogRecord
	for rows.Next() {
		l := &LogRecord{}
		if err := rows.Scan(&l.ID, &l.ScanID, &l.Time, &l.Level, &l.Stage, &l.Message, &l.CreatedAt); err != nil {
			continue
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CreateScan 创建新扫描记录
func (s *DB) CreateScan(projectName, targets string, configJSON string) (int64, error) {
	res, err := s.db.Exec(
		`INSERT INTO scans (project_name, start_time, targets, status, config) VALUES (?, ?, ?, 'running', ?)`,
		projectName, time.Now(), targets, configJSON,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateScanStatus 更新扫描状态
func (s *DB) UpdateScanStatus(scanID int64, status string, totalHost, totalPort, totalVuln int) error {
	if isTerminalScanStatus(status) {
		_, err := s.db.Exec(
			`UPDATE scans SET status=?, end_time=?, total_host=?, total_port=?, total_vuln=? WHERE id=?`,
			status, time.Now(), totalHost, totalPort, totalVuln, scanID,
		)
		return err
	}
	_, err := s.db.Exec(
		`UPDATE scans SET status=?, end_time=NULL, total_host=?, total_port=?, total_vuln=? WHERE id=?`,
		status, totalHost, totalPort, totalVuln, scanID,
	)
	return err
}

func isTerminalScanStatus(status string) bool {
	switch status {
	case "completed", "partial", "failed", "timeout", "stopped":
		return true
	default:
		return false
	}
}

func (s *DB) GetScanStatus(scanID int64) (string, error) {
	var status string
	err := s.db.QueryRow(`SELECT status FROM scans WHERE id=?`, scanID).Scan(&status)
	return status, err
}

// UpdateScanConfig updates the JSON config attached to a scan record.
func (s *DB) UpdateScanConfig(scanID int64, configJSON string) error {
	_, err := s.db.Exec(`UPDATE scans SET config=? WHERE id=?`, configJSON, scanID)
	return err
}

// GetScan 获取扫描记录
func (s *DB) GetScan(scanID int64) (*ScanRecord, error) {
	row := s.db.QueryRow(`SELECT id, COALESCE(project_name,''), start_time, end_time, COALESCE(targets,''), status, total_host, total_port, total_vuln, COALESCE(config,'') FROM scans WHERE id=?`, scanID)
	r := &ScanRecord{}
	var endTime sql.NullTime
	err := row.Scan(&r.ID, &r.ProjectName, &r.StartTime, &endTime, &r.Targets, &r.Status, &r.TotalHost, &r.TotalPort, &r.TotalVuln, &r.Config)
	if err != nil {
		return nil, err
	}
	if endTime.Valid {
		r.EndTime = endTime.Time
	}
	return r, nil
}

// ListScans 列出扫描记录
func (s *DB) ListScans(limit int) ([]*ScanRecord, error) {
	rows, err := s.db.Query(`SELECT id, COALESCE(project_name,''), start_time, end_time, COALESCE(targets,''), status, total_host, total_port, total_vuln, COALESCE(config,'') FROM scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []*ScanRecord
	for rows.Next() {
		r := &ScanRecord{}
		var endTime sql.NullTime
		if err := rows.Scan(&r.ID, &r.ProjectName, &r.StartTime, &endTime, &r.Targets, &r.Status, &r.TotalHost, &r.TotalPort, &r.TotalVuln, &r.Config); err != nil {
			continue
		}
		if endTime.Valid {
			r.EndTime = endTime.Time
		}
		records = append(records, r)
	}
	return records, nil
}

// InsertHost 插入主机记录
func (s *DB) InsertHost(scanID int64, host string, ports []int, services map[int]string, riskScore float64) error {
	portsJSON, _ := json.Marshal(ports)
	servicesJSON, _ := json.Marshal(services)
	now := time.Now()
	_, err := s.db.Exec(
		`INSERT INTO hosts (scan_id, host, ports, services, risk_score, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scanID, host, string(portsJSON), string(servicesJSON), riskScore, now, now,
	)
	return err
}

// InsertVuln 插入漏洞记录
func (s *DB) InsertVuln(scanID int64, host string, port int, service, vulnType string, severity float64, detail string) error {
	_, err := s.db.Exec(
		`INSERT INTO vulns (scan_id, host, port, service, type, severity, detail, time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		scanID, host, port, service, vulnType, severity, detail, time.Now(),
	)
	return err
}

// GetHostVulns 获取主机漏洞
func (s *DB) GetHostVulns(host string) ([]*VulnRecord, error) {
	rows, err := s.db.Query(`SELECT id, scan_id, host, port, service, type, severity, detail, time FROM vulns WHERE host=? ORDER BY time DESC`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vulns []*VulnRecord
	for rows.Next() {
		v := &VulnRecord{}
		if err := rows.Scan(&v.ID, &v.ScanID, &v.Host, &v.Port, &v.Service, &v.Type, &v.Severity, &v.Detail, &v.Time); err != nil {
			continue
		}
		vulns = append(vulns, v)
	}
	return vulns, nil
}

// SaveCheckpoint 保存扫描断点
func (s *DB) SaveCheckpoint(scanID int64, stage string, completed, pending, state interface{}) error {
	completedJSON, _ := json.Marshal(completed)
	pendingJSON, _ := json.Marshal(pending)
	stateJSON, _ := json.Marshal(state)

	_, err := s.db.Exec(
		`INSERT INTO checkpoints (scan_id, stage, completed_work, pending_work, state, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		scanID, stage, string(completedJSON), string(pendingJSON), string(stateJSON), time.Now(),
	)
	return err
}

// GetLatestCheckpoint 获取最新的断点
func (s *DB) GetLatestCheckpoint(scanID int64) (*CheckpointRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, scan_id, stage, completed_work, pending_work, state, created_at FROM checkpoints WHERE scan_id=? ORDER BY created_at DESC LIMIT 1`,
		scanID,
	)
	cp := &CheckpointRecord{}
	err := row.Scan(&cp.ID, &cp.ScanID, &cp.Stage, &cp.CompletedWork, &cp.PendingWork, &cp.State, &cp.CreatedAt)
	if err != nil {
		return nil, err
	}
	return cp, nil
}

// GetLatestCheckpointByStage 获取指定 stage 的最新断点（P14-L7 恢复链路）。
// TaskSpace（任务空间快照）与 PortScan（逐批坐标）分别读取时使用。
func (s *DB) GetLatestCheckpointByStage(scanID int64, stage string) (*CheckpointRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, scan_id, stage, completed_work, pending_work, state, created_at FROM checkpoints WHERE scan_id=? AND stage=? ORDER BY created_at DESC, id DESC LIMIT 1`,
		scanID, stage,
	)
	cp := &CheckpointRecord{}
	err := row.Scan(&cp.ID, &cp.ScanID, &cp.Stage, &cp.CompletedWork, &cp.PendingWork, &cp.State, &cp.CreatedAt)
	if err != nil {
		return nil, err
	}
	return cp, nil
}

// GetPausedScan 获取暂停的扫描（用于恢复）
func (s *DB) GetPausedScan() (*ScanRecord, error) {
	row := s.db.QueryRow(`SELECT id, COALESCE(project_name,''), start_time, end_time, targets, status, total_host, total_port, total_vuln, config FROM scans WHERE status='paused' ORDER BY id DESC LIMIT 1`)
	r := &ScanRecord{}
	var endTime sql.NullTime
	err := row.Scan(&r.ID, &r.ProjectName, &r.StartTime, &endTime, &r.Targets, &r.Status, &r.TotalHost, &r.TotalPort, &r.TotalVuln, &r.Config)
	if err != nil {
		return nil, err
	}
	if endTime.Valid {
		r.EndTime = endTime.Time
	}
	return r, nil
}

// Close 关闭数据库
func (s *DB) Close() error {
	return s.db.Close()
}

// DeleteScan 删除扫描记录及关联的主机、漏洞、断点数据，
// 并将剩余扫描记录的 ID 重排为连续序号（1,2,3...），避免 ID 持续累积。
func (s *DB) DeleteScan(scanID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // Commit 成功后 Rollback 为 no-op

	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM scan_logs WHERE scan_id=?`, []any{scanID}},
		{`DELETE FROM scan_progress WHERE scan_id=?`, []any{scanID}},
		{`DELETE FROM checkpoints WHERE scan_id=?`, []any{scanID}},
		{`DELETE FROM vulns WHERE scan_id=?`, []any{scanID}},
		{`DELETE FROM hosts WHERE scan_id=?`, []any{scanID}},
		{`DELETE FROM scans WHERE id=?`, []any{scanID}},
	} {
		if _, err := tx.Exec(stmt.sql, stmt.args...); err != nil {
			return fmt.Errorf("delete scan: %w", err)
		}
	}

	if err := resequenceScans(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteAllScans 清空所有扫描数据并重置自增序号
func (s *DB) DeleteAllScans() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, q := range []string{
		`DELETE FROM scan_logs`,
		`DELETE FROM scan_progress`,
		`DELETE FROM checkpoints`,
		`DELETE FROM vulns`,
		`DELETE FROM hosts`,
		`DELETE FROM scans`,
		`DELETE FROM sqlite_sequence WHERE name IN ('scans','hosts','vulns','checkpoints')`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("delete all: %w", err)
		}
	}
	return tx.Commit()
}

// resequenceScans 将 scans 表剩余记录的 ID 重排为 1..N（按原 ID 升序），
// 同步更新 hosts/vulns/checkpoints 的 scan_id 外键，并修正 sqlite_sequence。
// 升序处理时新 ID 恒 <= 旧 ID，不会与未处理的更大 ID 冲突。
func resequenceScans(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT id FROM scans ORDER BY id ASC`)
	if err != nil {
		return fmt.Errorf("resequence query: %w", err)
	}
	var oldIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		oldIDs = append(oldIDs, id)
	}
	rows.Close()

	for i, oldID := range oldIDs {
		newID := int64(i + 1)
		if newID == oldID {
			continue
		}
		for _, stmt := range []string{
			`UPDATE scans SET id=? WHERE id=?`,
			`UPDATE hosts SET scan_id=? WHERE scan_id=?`,
			`UPDATE vulns SET scan_id=? WHERE scan_id=?`,
			`UPDATE checkpoints SET scan_id=? WHERE scan_id=?`,
			`UPDATE scan_progress SET scan_id=? WHERE scan_id=?`,
			`UPDATE scan_logs SET scan_id=? WHERE scan_id=?`,
		} {
			if _, err := tx.Exec(stmt, newID, oldID); err != nil {
				return fmt.Errorf("resequence update: %w", err)
			}
		}
	}

	// 修正自增计数器，使下一条记录 ID 紧接 N
	n := int64(len(oldIDs))
	if n == 0 {
		if _, err := tx.Exec(`DELETE FROM sqlite_sequence WHERE name='scans'`); err != nil {
			return err
		}
	} else if _, err := tx.Exec(
		`UPDATE sqlite_sequence SET seq=? WHERE name='scans'`, n); err != nil {
		return err
	}
	return nil
}

// GetScanHosts 获取某次扫描的所有主机
func (s *DB) GetScanHosts(scanID int64) ([]*HostRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, scan_id, host, COALESCE(ports,'[]'), COALESCE(services,'{}'), COALESCE(os,''), risk_score, first_seen, last_seen FROM hosts WHERE scan_id=? ORDER BY risk_score DESC`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []*HostRecord
	for rows.Next() {
		h := &HostRecord{}
		if err := rows.Scan(&h.ID, &h.ScanID, &h.Host, &h.Ports, &h.Services, &h.OS, &h.RiskScore, &h.FirstSeen, &h.LastSeen); err != nil {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// GetScanVulns 获取某次扫描的所有漏洞
func (s *DB) GetScanVulns(scanID int64) ([]*VulnRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, scan_id, host, port, service, type, severity, detail, time FROM vulns WHERE scan_id=? ORDER BY severity DESC, time DESC`,
		scanID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var vulns []*VulnRecord
	for rows.Next() {
		v := &VulnRecord{}
		if err := rows.Scan(&v.ID, &v.ScanID, &v.Host, &v.Port, &v.Service, &v.Type, &v.Severity, &v.Detail, &v.Time); err != nil {
			continue
		}
		vulns = append(vulns, v)
	}
	return vulns, nil
}

// ListAllHosts 列出所有主机资产（去重取最新）
func (s *DB) ListAllHosts(limit int) ([]*HostRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, scan_id, host, COALESCE(ports,'[]'), COALESCE(services,'{}'), COALESCE(os,''), risk_score, first_seen, last_seen FROM hosts ORDER BY last_seen DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hosts []*HostRecord
	for rows.Next() {
		h := &HostRecord{}
		if err := rows.Scan(&h.ID, &h.ScanID, &h.Host, &h.Ports, &h.Services, &h.OS, &h.RiskScore, &h.FirstSeen, &h.LastSeen); err != nil {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// OverallStats 全局统计
type OverallStats struct {
	TotalScans int `json:"total_scans"`
	TotalHosts int `json:"total_hosts"`
	TotalPorts int `json:"total_ports"`
	TotalVulns int `json:"total_vulns"`
}

// GetOverallStats 获取全局统计
func (s *DB) GetOverallStats() (*OverallStats, error) {
	stats := &OverallStats{}

	s.db.QueryRow(`SELECT COUNT(*) FROM scans`).Scan(&stats.TotalScans)
	s.db.QueryRow(`SELECT COALESCE(SUM(total_host),0) FROM scans WHERE status='completed'`).Scan(&stats.TotalHosts)
	s.db.QueryRow(`SELECT COALESCE(SUM(total_port),0) FROM scans WHERE status='completed'`).Scan(&stats.TotalPorts)
	s.db.QueryRow(`SELECT COALESCE(SUM(total_vuln),0) FROM scans WHERE status='completed'`).Scan(&stats.TotalVulns)

	return stats, nil
}

// =============================================================================
// P1: 批量写入 — 使用事务将多条 INSERT 合并为一次提交
// =============================================================================

// HostBatchItem 批量插入主机的条目
type HostBatchItem struct {
	Host      string
	Ports     []int
	Services  map[int]string
	RiskScore float64
}

// VulnBatchItem 批量插入漏洞的条目
type VulnBatchItem struct {
	Host     string
	Port     int
	Service  string
	Type     string
	Severity float64
	Detail   string
}

// ServiceBatchItem 批量插入服务明细的条目。
type ServiceBatchItem struct {
	Host                  string
	Port                  int
	Service               string
	Version               string
	Title                 string
	Server                string
	Status                string
	URL                   string
	Fingerprints          []string
	FingerprintHits       []string
	FingerprintCategories string
	FaviconMMH3           string
	FaviconMD5            string
}

// SaveReport 批量保存聚合报告（主机 + 漏洞），单事务提交
// 将原来逐条 InsertHost/InsertVuln 改为批量写入，DB 写入速度提升 5-10x
// 当锁等待超过阈值时，自动降级跳过写入，避免阻塞扫描流程
func (s *DB) SaveReport(scanID int64, hosts []*HostBatchItem, allVulns []*VulnBatchItem) error {
	if scanID <= 0 {
		return nil
	}

	// 检查是否已降级
	if s.writeDisabled.Load() {
		return nil // 降级：跳过写入
	}

	tx, err := s.db.Begin()
	if err != nil {
		s.lockFailCount.Add(1)
		s.checkDegradation()
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback() // Commit 成功后 Rollback 为 no-op

	now := time.Now()

	// 批量插入主机
	if len(hosts) > 0 {
		hostStmt, err := tx.Prepare(
			`INSERT INTO hosts (scan_id, host, ports, services, risk_score, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			s.lockFailCount.Add(1)
			s.checkDegradation()
			return fmt.Errorf("prepare hosts: %w", err)
		}
		defer hostStmt.Close()

		for _, h := range hosts {
			portsJSON, _ := json.Marshal(h.Ports)
			servicesJSON, _ := json.Marshal(h.Services)
			if _, err := hostStmt.Exec(scanID, h.Host, string(portsJSON), string(servicesJSON), h.RiskScore, now, now); err != nil {
				s.lockFailCount.Add(1)
				s.checkDegradation()
				return fmt.Errorf("insert host %s: %w", h.Host, err)
			}
		}
	}

	// 批量插入漏洞
	if len(allVulns) > 0 {
		vulnStmt, err := tx.Prepare(
			`INSERT INTO vulns (scan_id, host, port, service, type, severity, detail, time) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			s.lockFailCount.Add(1)
			s.checkDegradation()
			return fmt.Errorf("prepare vulns: %w", err)
		}
		defer vulnStmt.Close()

		for _, v := range allVulns {
			if _, err := vulnStmt.Exec(scanID, v.Host, v.Port, v.Service, v.Type, v.Severity, v.Detail, now); err != nil {
				s.lockFailCount.Add(1)
				s.checkDegradation()
				return fmt.Errorf("insert vuln %s:%d: %w", v.Host, v.Port, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		s.lockFailCount.Add(1)
		s.checkDegradation()
		return fmt.Errorf("commit: %w", err)
	}

	// 写入成功，重置失败计数
	s.lockFailCount.Store(0)
	return nil
}

// SaveServiceDetails 批量保存服务明细，便于 Web 指纹和标题结果结构化查询。
func (s *DB) SaveServiceDetails(scanID int64, services []*ServiceBatchItem) error {
	if scanID <= 0 || len(services) == 0 {
		return nil
	}
	if s.writeDisabled.Load() {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		s.lockFailCount.Add(1)
		s.checkDegradation()
		return fmt.Errorf("begin service tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO services (
		scan_id, host, port, service, version, title, server, status, url,
		fingerprints, fingerprint_hits, fingerprint_categories, favicon_mmh3, favicon_md5, time
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		s.lockFailCount.Add(1)
		s.checkDegradation()
		return fmt.Errorf("prepare services: %w", err)
	}
	defer stmt.Close()

	now := time.Now()
	for _, svc := range services {
		if svc == nil || svc.Host == "" || svc.Port <= 0 {
			continue
		}
		if _, err := stmt.Exec(
			scanID,
			svc.Host,
			svc.Port,
			svc.Service,
			svc.Version,
			svc.Title,
			svc.Server,
			svc.Status,
			svc.URL,
			strings.Join(svc.Fingerprints, ","),
			strings.Join(svc.FingerprintHits, ","),
			svc.FingerprintCategories,
			svc.FaviconMMH3,
			svc.FaviconMD5,
			now,
		); err != nil {
			s.lockFailCount.Add(1)
			s.checkDegradation()
			return fmt.Errorf("insert service %s:%d: %w", svc.Host, svc.Port, err)
		}
	}
	if err := tx.Commit(); err != nil {
		s.lockFailCount.Add(1)
		s.checkDegradation()
		return fmt.Errorf("commit services: %w", err)
	}
	s.lockFailCount.Store(0)
	return nil
}

// checkDegradation 检查是否需要降级
func (s *DB) checkDegradation() {
	if s.lockFailCount.Load() >= s.maxLockFails {
		s.writeDisabled.Store(true)
	}
}

// IsWriteDisabled 返回写入是否已降级
func (s *DB) IsWriteDisabled() bool {
	return s.writeDisabled.Load()
}

// GetLockFailCount 获取锁失败次数
func (s *DB) GetLockFailCount() int64 {
	return s.lockFailCount.Load()
}

// SaveReportFromAggregator 从 aggregator.Report 构建批量数据并保存
func (s *DB) SaveReportFromAggregator(scanID int64, rpt interface{ GetHosts() []interface{} }) error {
	// 此方法为兼容预留，实际使用 SaveReport
	return nil
}
