package log

import (
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

const (
	LevelDebug   = "DEBUG"
	LevelBase    = "BASE"
	LevelInfo    = "INFO"
	LevelSuccess = "SUCCESS"
	LevelError   = "ERROR"
)

var levelColors = map[string]color.Attribute{
	LevelError:   color.FgBlue,
	LevelBase:    color.FgYellow,
	LevelInfo:    color.FgGreen,
	LevelSuccess: color.FgRed,
	LevelDebug:   color.FgWhite,
}

type Logger struct {
	mu        sync.Mutex
	startTime time.Time
	level     string
	noColor   bool
	silent    bool
	out       io.Writer
}

func New(level string, noColor, silent bool, out io.Writer) *Logger {
	return &Logger{
		startTime: time.Now(),
		level:     strings.ToUpper(level),
		noColor:   noColor,
		silent:    silent,
		out:       out,
	}
}

func (l *Logger) shouldLog(level string) bool {
	if l.silent && level != LevelSuccess && level != LevelError {
		return false
	}
	if l.level != "ALL" && l.level != "DEBUG" {
		if level == LevelDebug {
			return false
		}
	}
	return true
}

func (l *Logger) log(level, msg string) {
	if !l.shouldLog(level) {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	elapsed := time.Since(l.startTime)
	timeStr := formatElapsed(elapsed)

	prefix := "   "
	switch level {
	case LevelSuccess:
		prefix = "[+]"
	case LevelInfo:
		prefix = "[*]"
	case LevelError:
		prefix = "[-]"
	}

	line := fmt.Sprintf("[%s] %s %s", timeStr, prefix, msg)

	if !l.noColor {
		if attr, ok := levelColors[level]; ok {
			color.New(attr).Fprintln(l.out, line)
			return
		}
	}
	fmt.Fprintln(l.out, line)
}

func (l *Logger) Debug(msg string)   { l.log(LevelDebug, msg) }
func (l *Logger) Base(msg string)    { l.log(LevelBase, msg) }
func (l *Logger) Info(msg string)    { l.log(LevelInfo, msg) }
func (l *Logger) Success(msg string) { l.log(LevelSuccess, msg) }

func (l *Logger) Error(msg string) {
	_, file, line, ok := runtime.Caller(1)
	if !ok {
		file = "unknown"
		line = 0
	}
	file = filepath.Base(file)
	l.log(LevelError, fmt.Sprintf("%s:%d - %s", file, line, msg))
}

func (l *Logger) Debugf(format string, args ...any)   { l.Debug(fmt.Sprintf(format, args...)) }
func (l *Logger) Basef(format string, args ...any)    { l.Base(fmt.Sprintf(format, args...)) }
func (l *Logger) Infof(format string, args ...any)    { l.Info(fmt.Sprintf(format, args...)) }
func (l *Logger) Successf(format string, args ...any) { l.Success(fmt.Sprintf(format, args...)) }
func (l *Logger) Errorf(format string, args ...any)   { l.Error(fmt.Sprintf(format, args...)) }

func formatElapsed(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%dm%ds", int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60)
	}
}
