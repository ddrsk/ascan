package scheduler

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
)

// Scheduler 定时任务调度器
type Scheduler struct {
	cron     *cron.Cron
	tasks    []*Task
	mu       sync.RWMutex
	taskFile string
	onRun    func(task *Task)
}

// Task 定时扫描任务
type Task struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	CronExpr    string    `json:"cron_expr"`
	Targets     string    `json:"targets"`
	Ports       string    `json:"ports"`
	ScanMode    string    `json:"scan_mode"`
	Enabled     bool      `json:"enabled"`
	LastRun     time.Time `json:"last_run"`
	NextRun     time.Time `json:"next_run"`
	RunCount    int       `json:"run_count"`
	LastStatus  string    `json:"last_status"`
	cronEntryID cron.EntryID
}

// New 创建调度器
func New(onRun func(task *Task)) *Scheduler {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".ascan")
	os.MkdirAll(dir, 0755)

	s := &Scheduler{
		cron:     cron.New(cron.WithSeconds()),
		taskFile: filepath.Join(dir, "scheduled_tasks.json"),
		onRun:    onRun,
	}
	s.loadTasks()
	return s
}

// Start 启动调度器
func (s *Scheduler) Start() {
	s.mu.RLock()
	for _, task := range s.tasks {
		if task.Enabled {
			s.scheduleTask(task)
		}
	}
	s.mu.RUnlock()
	s.cron.Start()
}

// Stop 停止调度器
func (s *Scheduler) Stop() {
	s.cron.Stop()
}

// AddTask 添加定时任务
func (s *Scheduler) AddTask(task *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if task.ID == "" {
		task.ID = fmt.Sprintf("task_%d", time.Now().UnixNano())
	}

	if err := s.scheduleTask(task); err != nil {
		return err
	}

	s.tasks = append(s.tasks, task)
	s.saveTasks()
	return nil
}

// RemoveTask 移除定时任务
func (s *Scheduler) RemoveTask(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, task := range s.tasks {
		if task.ID == id {
			if task.cronEntryID > 0 {
				s.cron.Remove(task.cronEntryID)
			}
			s.tasks = append(s.tasks[:i], s.tasks[i+1:]...)
			s.saveTasks()
			return nil
		}
	}
	return fmt.Errorf("task %s not found", id)
}

// ListTasks 列出所有任务
func (s *Scheduler) ListTasks() []*Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]*Task, len(s.tasks))
	copy(result, s.tasks)

	// 更新下次运行时间
	for _, t := range result {
		if t.cronEntryID > 0 {
			entry := s.cron.Entry(t.cronEntryID)
			if !entry.Next.IsZero() {
				t.NextRun = entry.Next
			}
		}
	}

	return result
}

// ToggleTask 启用/禁用任务
func (s *Scheduler) ToggleTask(id string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, task := range s.tasks {
		if task.ID == id {
			task.Enabled = enabled
			if enabled {
				s.scheduleTask(task)
			} else if task.cronEntryID > 0 {
				s.cron.Remove(task.cronEntryID)
				task.cronEntryID = 0
			}
			s.saveTasks()
			return nil
		}
	}
	return fmt.Errorf("task %s not found", id)
}

func (s *Scheduler) scheduleTask(task *Task) error {
	if task.cronEntryID > 0 {
		s.cron.Remove(task.cronEntryID)
	}

	t := task
	entryID, err := s.cron.AddFunc(task.CronExpr, func() {
		t.LastRun = time.Now()
		t.RunCount++
		t.LastStatus = "running"

		if s.onRun != nil {
			s.onRun(t)
		}

		s.mu.Lock()
		s.saveTasks()
		s.mu.Unlock()
	})
	if err != nil {
		return fmt.Errorf("invalid cron expression %q: %w", task.CronExpr, err)
	}

	task.cronEntryID = entryID
	return nil
}

func (s *Scheduler) loadTasks() {
	data, err := os.ReadFile(s.taskFile)
	if err != nil {
		return
	}
	json.Unmarshal(data, &s.tasks)
}

func (s *Scheduler) saveTasks() {
	data, _ := json.MarshalIndent(s.tasks, "", "  ")
	os.WriteFile(s.taskFile, data, 0644)
}

// MarkTaskDone 标记任务完成
func (s *Scheduler) MarkTaskDone(id, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, task := range s.tasks {
		if task.ID == id {
			task.LastStatus = status
			break
		}
	}
	s.saveTasks()
}
