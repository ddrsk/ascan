package Plugins

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/vuln"
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRedis 一个最小 RESP 文本协议 Redis 模拟服务器。
type fakeRedis struct {
	ln         net.Listener
	requirePwd string
	dir        string
	dbfile     string
	mu         sync.Mutex
	configSets []string // 记录 CONFIG SET dir/dbfilename 调用顺序
}

func newFakeRedis(t *testing.T, requirePwd string) *fakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{
		ln:         ln,
		requirePwd: requirePwd,
		dir:        "/var/lib/redis",
		dbfile:     "dump.rdb",
	}
	go f.serve()
	return f
}

func (f *fakeRedis) addr() string { return f.ln.Addr().String() }

func (f *fakeRedis) close() { _ = f.ln.Close() }

func (f *fakeRedis) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeRedis) handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	authed := f.requirePwd == ""

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) == 0 {
			continue
		}
		cmd := strings.ToLower(parts[0])

		f.mu.Lock()
		if cmd != "auth" && f.requirePwd != "" && !authed {
			f.mu.Unlock()
			_, _ = writer.WriteString("-NOAUTH Authentication required.\r\n")
			_ = writer.Flush()
			continue
		}
		f.mu.Unlock()

		switch cmd {
		case "auth":
			if len(parts) >= 2 && parts[1] == f.requirePwd {
				authed = true
				_, _ = writer.WriteString("+OK\r\n")
			} else {
				_, _ = writer.WriteString("-ERR invalid password\r\n")
			}
		case "info":
			content := "# Server\r\nredis_version:6.0.0\r\nos:linux\r\n"
			f.writeBulk(writer, content)
		case "config":
			if len(parts) >= 3 {
				switch strings.ToLower(parts[1]) {
				case "get":
					switch strings.ToLower(parts[2]) {
					case "dir":
						f.writeArray(writer, []string{"dir", f.snapshotDir()})
					case "dbfilename":
						f.writeArray(writer, []string{"dbfilename", f.snapshotFile()})
					default:
						_, _ = writer.WriteString("-ERR unknown config parameter\r\n")
					}
				case "set":
					if len(parts) >= 4 {
						switch strings.ToLower(parts[2]) {
						case "dir":
							f.mu.Lock()
							f.configSets = append(f.configSets, "dir="+parts[3])
							f.dir = parts[3]
							f.mu.Unlock()
							_, _ = writer.WriteString("+OK\r\n")
						case "dbfilename":
							f.mu.Lock()
							f.configSets = append(f.configSets, "dbfilename="+parts[3])
							f.dbfile = parts[3]
							f.mu.Unlock()
							_, _ = writer.WriteString("+OK\r\n")
						default:
							_, _ = writer.WriteString("-ERR unknown config parameter\r\n")
						}
					} else {
						_, _ = writer.WriteString("-ERR wrong number of arguments\r\n")
					}
				default:
					_, _ = writer.WriteString("-ERR unknown command\r\n")
				}
			} else {
				_, _ = writer.WriteString("-ERR wrong number of arguments\r\n")
			}
		case "set":
			_, _ = writer.WriteString("+OK\r\n")
		case "save":
			_, _ = writer.WriteString("+OK\r\n")
		default:
			_, _ = writer.WriteString("-ERR unknown command '" + cmd + "'\r\n")
		}
		_ = writer.Flush()
	}
}

func (f *fakeRedis) writeBulk(w *bufio.Writer, content string) {
	_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(content), content)
}

func (f *fakeRedis) writeArray(w *bufio.Writer, items []string) {
	_, _ = fmt.Fprintf(w, "*%d\r\n", len(items))
	for _, item := range items {
		_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(item), item)
	}
}

func (f *fakeRedis) snapshotDir() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dir
}

func (f *fakeRedis) snapshotFile() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dbfile
}

func (f *fakeRedis) configSetLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.configSets...)
	return out
}

func redisTestCtx(t *testing.T, addr string, mutate func(cfg *config.ScanConfig)) (*vulnPluginHarness, *pipeline.ServiceResult) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Timeout = 2 * time.Second
	if mutate != nil {
		mutate(cfg)
	}
	collector, err := result.NewCollector(os.DevNull, "txt")
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New("ALL", true, true, io.Discard)
	target := pipeline.ServiceResult{Host: "127.0.0.1", Port: portOf(t, addr), Service: "redis"}
	return &vulnPluginHarness{cfg: cfg, collector: collector, logger: logger, target: target}, &target
}

type vulnPluginHarness struct {
	cfg       *config.ScanConfig
	collector *result.Collector
	logger    *log.Logger
	target    pipeline.ServiceResult
}

func (h *vulnPluginHarness) runRedisScan(t *testing.T) {
	t.Helper()
	pctx := pluginCtxFor(h.cfg, h.target, "redis", h.collector, h.logger)
	if err := RedisScanV2(pctx); err != nil {
		t.Fatalf("RedisScanV2 错误: %v", err)
	}
}

func (h *vulnPluginHarness) findingTypes() []string {
	var types []string
	for _, r := range h.collector.Results() {
		if r == nil || r.Type != result.VULN {
			continue
		}
		if typ, _ := r.Details["type"].(string); typ != "" {
			types = append(types, typ)
		}
	}
	return types
}

func (h *vulnPluginHarness) exploitResult(success bool) bool {
	for _, r := range h.collector.Results() {
		if r == nil || r.Type != result.VULN {
			continue
		}
		if v, _ := r.Details["exploit_success"].(bool); v == success {
			return true
		}
	}
	return false
}

func TestRedisV2UnauthDetected(t *testing.T) {
	srv := newFakeRedis(t, "")
	defer srv.close()

	h, _ := redisTestCtx(t, srv.addr(), nil)
	h.runRedisScan(t)

	types := h.findingTypes()
	if !containsStr(types, "redis-unauthorized") {
		t.Fatalf("应产出 redis-unauthorized, got %v", types)
	}
	if containsStr(types, "exploit-redis-write-key") {
		t.Fatalf("默认不应执行利用, got %v", types)
	}
}

func TestRedisV2WeakPassword(t *testing.T) {
	srv := newFakeRedis(t, "secret123")
	defer srv.close()

	h, _ := redisTestCtx(t, srv.addr(), func(cfg *config.ScanConfig) {
		cfg.Passwords = []string{"wrong", "secret123"}
	})
	h.runRedisScan(t)

	types := h.findingTypes()
	if containsStr(types, "redis-unauthorized") {
		t.Fatalf("需要密码的 Redis 不应误报未授权: %v", types)
	}
	if !containsStr(types, "redis-weak-password") {
		t.Fatalf("应产出 redis-weak-password, got %v", types)
	}
}

func TestRedisV2ExploitGatedAndRestored(t *testing.T) {
	srv := newFakeRedis(t, "")
	defer srv.close()

	// 1) 未启用 -exploit 时，即使带写入参数也只检测
	h1, _ := redisTestCtx(t, srv.addr(), func(cfg *config.ScanConfig) {
		cfg.RedisWritePath = "/tmp/pwn.txt"
		cfg.RedisWriteContent = "owned"
	})
	h1.runRedisScan(t)
	if h1.exploitResult(true) {
		t.Fatalf("未启用 -exploit redis-write-key 不应执行利用")
	}

	// 2) 启用后执行并恢复配置
	h2, _ := redisTestCtx(t, srv.addr(), func(cfg *config.ScanConfig) {
		cfg.Exploits = []string{"redis-write-key"}
		cfg.RedisWritePath = "/tmp/pwn.txt"
		cfg.RedisWriteContent = "owned"
	})
	h2.runRedisScan(t)

	types := h2.findingTypes()
	if !containsStr(types, "redis-unauthorized") {
		t.Fatalf("应产出未授权结果, got %v", types)
	}
	if !h2.exploitResult(true) {
		t.Fatalf("应产出 exploit_success=true 结果, types=%v", types)
	}

	// 配置恢复检查：dir/dbfilename 应回到初始值
	logs := srv.configSetLog()
	if got := srv.snapshotDir(); got != "/var/lib/redis" {
		t.Errorf("利用后 dir 未恢复: %q, log=%v", got, logs)
	}
	if got := srv.snapshotFile(); got != "dump.rdb" {
		t.Errorf("利用后 dbfilename 未恢复: %q, log=%v", got, logs)
	}
	if len(logs) < 2 {
		t.Fatalf("应记录 CONFIG SET dir/dbfilename, got %v", logs)
	}
}

func pluginCtxFor(cfg *config.ScanConfig, target pipeline.ServiceResult, plugin string, collector *result.Collector, logger *log.Logger) *vuln.PluginContext {
	return &vuln.PluginContext{
		Context:    context.Background(),
		Target:     target,
		Config:     cfg,
		Logger:     logger,
		Collector:  collector,
		PluginName: plugin,
	}
}

func containsStr(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}
