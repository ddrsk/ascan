package service

import (
	"ascan/internal/fingerprint"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Stage struct {
	fpEngine *fingerprint.Engine
}

func NewStage() *Stage {
	db := fingerprint.DefaultProbeRules()
	return &Stage{
		fpEngine: fingerprint.NewEngine(db, 3*time.Second),
	}
}

func (s *Stage) Name() string { return "ServiceScan" }

func (s *Stage) Run(ctx *pipeline.Context) error {
	ports := tcpServiceTargets(ctx.OpenPorts)
	if len(ports) == 0 {
		return nil
	}

	timeout := ctx.Config.Timeout
	threads := ctx.Config.ModuleThreads
	if threads <= 0 {
		threads = 1
	}
	sem := make(chan struct{}, threads)
	var mu sync.Mutex
	var wg sync.WaitGroup

	if !ctx.Config.EnableFinger {
		ctx.Logger.Base("轻量协议识别中...")
		for _, pr := range ports {
			if err := serviceControlError(ctx); err != nil {
				wg.Wait()
				return err
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.BaseContext().Done():
				wg.Wait()
				return ctx.BaseContext().Err()
			}
			wg.Add(1)
			go func(host string, port int) {
				defer func() { <-sem; wg.Done() }()

				svc := quickProbeContext(ctx.BaseContext(), host, port, timeout)
				if ctx.BaseContext().Err() != nil {
					return
				}
				mu.Lock()
				ctx.Services = append(ctx.Services, svc)
				mu.Unlock()

				// 写入 Collector 以供聚合报告和数据库持久化
				if svc.Service != "" && svc.Service != "unknown" {
					ctx.Collector.Add(&result.Result{
						Time:    time.Now(),
						Type:    result.SERVICE,
						Host:    svc.Host,
						Port:    svc.Port,
						Status:  "identified",
						Details: serviceDetails(svc),
					})
				}
			}(pr.Host, pr.Port)
		}
		wg.Wait()
		if err := serviceControlError(ctx); err != nil {
			return err
		}
		ctx.Logger.Basef("协议识别完成, 识别 %d/%d 个服务", countIdentified(ctx.Services), len(ports))
		return nil
	}

	// 完整模式：使用指纹引擎进行专业级探测
	s.fpEngine.SetMaxRarity(7)
	s.fpEngine.SetMaxProbes(3)

	ctx.Logger.Base("完整服务探测中（指纹引擎）...")
	for _, pr := range ports {
		if err := serviceControlError(ctx); err != nil {
			wg.Wait()
			return err
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.BaseContext().Done():
			wg.Wait()
			return ctx.BaseContext().Err()
		}
		wg.Add(1)
		go func(host string, port int) {
			defer func() { <-sem; wg.Done() }()

			svc := s.probeWithEngine(host, port, timeout)
			mu.Lock()
			ctx.Services = append(ctx.Services, svc)
			mu.Unlock()

			if svc.Service != "" && svc.Service != "unknown" {
				ctx.Collector.Add(&result.Result{
					Time:    time.Now(),
					Type:    result.SERVICE,
					Host:    svc.Host,
					Port:    svc.Port,
					Status:  "identified",
					Details: serviceDetails(svc),
				})
				ctx.Logger.Infof("服务识别 %s:%d => [%s] %s (置信度:%s)",
					host, port, svc.Service, svc.Version, svc.Extras["confidence"])
			}
		}(pr.Host, pr.Port)
	}
	wg.Wait()
	if err := serviceControlError(ctx); err != nil {
		return err
	}

	ctx.Logger.Basef("服务探测完成, 识别 %d 个服务", countIdentified(ctx.Services))
	return nil
}

// probeWithEngine 使用指纹引擎进行专业探测
func (s *Stage) probeWithEngine(host string, port int, timeout time.Duration) pipeline.ServiceResult {
	svc := pipeline.ServiceResult{
		Host:   host,
		Port:   port,
		Extras: make(map[string]string),
	}

	info := s.fpEngine.IdentifyService(host, port)
	if info != nil && info.Service != "" {
		svc.Service = info.Service
		svc.Version = info.Version
		svc.Banner = info.Banner
		svc.Extras["confidence"] = fmt.Sprintf("%d", info.Confidence)
		svc.Extras["method"] = info.Method
		if info.OS != "" {
			svc.Extras["os"] = info.OS
		}
		if info.VendorProduct != "" {
			svc.Extras["product"] = info.VendorProduct
		}
		return svc
	}

	// 引擎未能识别，回退到端口猜测
	guess := fingerprint.PortServiceGuess(port)
	if guess != nil {
		svc.Service = guess.Service
		svc.Extras["confidence"] = fmt.Sprintf("%d", guess.Confidence)
		svc.Extras["method"] = guess.Method
	}
	return svc
}

// quickProbe 轻量协议识别：尝试读取banner，若无banner则按端口猜测
func quickProbe(host string, port int, timeout time.Duration) pipeline.ServiceResult {
	return quickProbeContext(context.Background(), host, port, timeout)
}

func quickProbeContext(ctx context.Context, host string, port int, timeout time.Duration) pipeline.ServiceResult {
	svc := pipeline.ServiceResult{
		Host:   host,
		Port:   port,
		Extras: make(map[string]string),
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	quickTimeout := timeout / 2
	if quickTimeout < 500*time.Millisecond {
		quickTimeout = 500 * time.Millisecond
	}

	dialer := net.Dialer{Timeout: quickTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		svc.Service = guessServiceByPort(port)
		return svc
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	conn.SetReadDeadline(time.Now().Add(quickTimeout))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n > 0 {
		banner := string(buf[:n])
		svc.Banner = strings.TrimSpace(banner)
		info := fingerprint.BannerIdentify(banner, port)
		if info != nil {
			svc.Service = info.Service
			svc.Version = info.Version
			svc.Extras["confidence"] = fmt.Sprintf("%d", info.Confidence)
			svc.Extras["method"] = "banner"
			return svc
		}
		svc.Service = guessServiceByPort(port)
		return svc
	}

	svc.Service = guessServiceByPort(port)
	return svc
}

func serviceControlError(ctx *pipeline.Context) error {
	if err := ctx.BaseContext().Err(); err != nil {
		return err
	}
	return ctx.ControlError()
}

func tcpServiceTargets(ports []pipeline.PortResult) []pipeline.PortResult {
	seen := make(map[string]struct{}, len(ports))
	var targets []pipeline.PortResult
	for _, port := range ports {
		if strings.EqualFold(port.Protocol, "udp") {
			continue
		}
		key := net.JoinHostPort(port.Host, strconv.Itoa(port.Port))
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, port)
	}
	return targets
}

func guessServiceByPort(port int) string {
	info := fingerprint.PortServiceGuess(port)
	if info != nil {
		return info.Service
	}
	return ""
}

func countIdentified(services []pipeline.ServiceResult) int {
	n := 0
	for _, s := range services {
		if s.Service != "" && s.Service != "unknown" {
			n++
		}
	}
	return n
}

func serviceDetails(svc pipeline.ServiceResult) map[string]any {
	details := map[string]any{
		"service": svc.Service,
		"banner":  svc.Banner,
	}
	if svc.Version != "" {
		details["version"] = svc.Version
	}
	for key, value := range svc.Extras {
		if strings.TrimSpace(value) == "" {
			continue
		}
		switch key {
		case "status", "status_code", "content_length":
			if n, err := strconv.Atoi(value); err == nil {
				details[key] = n
			} else {
				details[key] = value
			}
		case "fingerprints":
			var fingerprints []string
			for _, item := range strings.Split(value, ",") {
				if item = strings.TrimSpace(item); item != "" {
					fingerprints = append(fingerprints, item)
				}
			}
			if len(fingerprints) > 0 {
				details[key] = fingerprints
			}
		default:
			details[key] = value
		}
	}
	return details
}
