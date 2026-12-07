package poc

import (
	"embed"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

//go:embed templates
var templatesFS embed.FS

// Loader POC 模板加载器
type Loader struct {
	mu      sync.Mutex
	path    string // 外部模板目录/文件（空=仅内嵌）
	filter  string // 模板名过滤（-pocname）
	loaded  []*Template
	loadErr string
	report  LoadReport
}

// LoadReport 描述模板库与 P8 安全子集的兼容情况。
type LoadReport struct {
	EmbeddedFiles      int
	ExternalFiles      int
	ExternalCompatible int
	Loaded             int
	Filtered           int
	Deduplicated       int
	Skipped            int
	SkipReasons        map[string]int
	Examples           []string
}

// NewLoader 创建加载器（惰性加载：首次调用 Templates() 时才解析）
func NewLoader(path, filter string) *Loader {
	return &Loader{path: strings.TrimSpace(path), filter: strings.TrimSpace(filter)}
}

// LoadError 返回加载失败原因（外部路径不可用等）
func (l *Loader) LoadError() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loaded == nil {
		l.loadLocked()
	}
	return l.loadErr
}

// Templates 返回已加载的模板列表（内嵌 + 外部）
func (l *Loader) Templates() []*Template {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loaded == nil {
		l.loadLocked()
	}
	out := make([]*Template, len(l.loaded))
	copy(out, l.loaded)
	return out
}

// Report 返回模板兼容审计快照。
func (l *Loader) Report() LoadReport {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loaded == nil {
		l.loadLocked()
	}
	out := l.report
	out.SkipReasons = make(map[string]int, len(l.report.SkipReasons))
	for reason, count := range l.report.SkipReasons {
		out.SkipReasons[reason] = count
	}
	out.Examples = append([]string{}, l.report.Examples...)
	return out
}

// loadLocked 加载内嵌 + 外部模板（调用方持锁）
func (l *Loader) loadLocked() {
	var all []*Template
	var errs []string
	report := LoadReport{SkipReasons: make(map[string]int)}

	// 1. 内嵌模板
	embedded, embeddedFiles := loadEmbeddedTemplates()
	report.EmbeddedFiles = embeddedFiles
	for _, tmpl := range embedded {
		if reason, err := CheckCompatibility(tmpl); err != nil {
			recordTemplateSkip(&report, reason, tmpl.ID+": "+err.Error())
			continue
		}
		all = append(all, tmpl)
	}

	// 2. 外部路径（可选）
	if l.path != "" {
		external, externalReport, err := loadExternalTemplatesDetailed(l.path)
		report.ExternalFiles = externalReport.ExternalFiles
		report.ExternalCompatible = externalReport.ExternalCompatible
		report.Skipped += externalReport.Skipped
		for reason, count := range externalReport.SkipReasons {
			report.SkipReasons[reason] += count
		}
		for _, example := range externalReport.Examples {
			if len(report.Examples) < 8 {
				report.Examples = append(report.Examples, example)
			}
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		all = append(all, external...)
	}

	// 3. 按 -pocname 过滤（匹配 name/id 子串）
	filtered := filterTemplates(all, l.filter)
	report.Filtered = len(all) - len(filtered)

	// 去重（外部可覆盖内嵌同名模板）
	deduped := dedupTemplates(filtered)
	report.Deduplicated = len(filtered) - len(deduped)
	report.Loaded = len(deduped)

	sort.Slice(deduped, func(i, j int) bool {
		return deduped[i].Name < deduped[j].Name
	})

	l.loaded = deduped
	l.report = report
	if len(errs) > 0 {
		l.loadErr = strings.Join(errs, "; ")
	}
}

func loadEmbeddedTemplates() ([]*Template, int) {
	entries, err := templatesFS.ReadDir("templates")
	if err != nil {
		return nil, 0
	}
	var out []*Template
	files := 0
	for _, entry := range entries {
		if entry.IsDir() || !isYAMLFile(entry.Name()) {
			continue
		}
		files++
		data, err := templatesFS.ReadFile("templates/" + entry.Name())
		if err != nil {
			continue
		}
		if t, err := LoadTemplate(data, "embedded"); err == nil && t != nil {
			out = append(out, t)
		}
	}
	return out, files
}

func loadExternalTemplates(path string) ([]*Template, error) {
	templates, _, err := loadExternalTemplatesDetailed(path)
	return templates, err
}

func loadExternalTemplatesDetailed(path string) ([]*Template, LoadReport, error) {
	report := LoadReport{SkipReasons: make(map[string]int)}
	files, err := collectTemplateFiles(path)
	if err != nil {
		return nil, report, fmt.Errorf("外部 POC 路径不可用: %w", err)
	}
	report.ExternalFiles = len(files)
	if len(files) == 0 {
		return nil, report, fmt.Errorf("外部 POC 路径无 yaml/yml 模板: %s", path)
	}
	var out []*Template
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			recordTemplateSkip(&report, "read-error", file+": "+err.Error())
			continue
		}
		t, err := LoadTemplate(data, "external")
		if err != nil {
			reason := "parse-error"
			if strings.Contains(err.Error(), "unsupported template format") {
				reason = "unsupported-format"
			}
			recordTemplateSkip(&report, reason, file+": "+err.Error())
			continue
		}
		if reason, compatErr := CheckCompatibility(t); compatErr != nil {
			recordTemplateSkip(&report, reason, file+": "+compatErr.Error())
			continue
		}
		out = append(out, t)
		report.ExternalCompatible++
	}
	if len(out) == 0 {
		return nil, report, fmt.Errorf("外部 POC 无兼容的只读检测模板: %s", path)
	}
	return out, report, nil
}

func recordTemplateSkip(report *LoadReport, reason, example string) {
	if report == nil {
		return
	}
	if reason == "" {
		reason = "unknown"
	}
	report.Skipped++
	if report.SkipReasons == nil {
		report.SkipReasons = make(map[string]int)
	}
	report.SkipReasons[reason]++
	if example != "" && len(report.Examples) < 8 {
		report.Examples = append(report.Examples, example)
	}
}

func filterTemplates(templates []*Template, filter string) []*Template {
	filter = strings.ToLower(strings.TrimSpace(filter))
	if filter == "" {
		return templates
	}
	var out []*Template
	for _, t := range templates {
		if strings.Contains(strings.ToLower(t.Name), filter) || strings.Contains(strings.ToLower(t.ID), filter) {
			out = append(out, t)
		}
	}
	return out
}

func dedupTemplates(templates []*Template) []*Template {
	seen := make(map[string]struct{}, len(templates))
	var out []*Template
	for _, t := range templates {
		key := strings.ToLower(t.ID)
		if key == "" {
			key = strings.ToLower(t.Name)
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	return out
}

func isYAMLFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
}
