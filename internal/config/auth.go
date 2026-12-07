package config

import "time"

func (cfg *ScanConfig) CredentialTimeout() time.Duration {
	if cfg != nil && cfg.BruteTimeout > 0 {
		return cfg.BruteTimeout
	}
	return 60 * time.Second
}
