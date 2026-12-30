package config

import (
	"fmt"
	"testing"
)

func BenchmarkUpsertHostsBatch_100(b *testing.B) {
	hosts := make([]Host, 100)
	for h := 0; h < 100; h++ {
		hosts[h] = Host{
			Alias:    fmt.Sprintf("host-%03d", h),
			Group:    "prod",
			Hostname: fmt.Sprintf("10.0.%d.%d", h/250, (h%250)+1),
			User:     "deploy",
			Port:     22,
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		mgr, err := Load(dir)
		if err != nil {
			b.Fatalf("Load: %v", err)
		}
		if _, err := mgr.UpsertHostsBatch(nil, hosts, true, false); err != nil {
			b.Fatalf("UpsertHostsBatch: %v", err)
		}
	}
}

func BenchmarkUpsertHostsBatch_500(b *testing.B) {
	hosts := make([]Host, 500)
	for h := 0; h < 500; h++ {
		hosts[h] = Host{
			Alias:    fmt.Sprintf("host-%03d", h),
			Group:    fmt.Sprintf("grp-%d", h%5),
			Hostname: fmt.Sprintf("10.0.%d.%d", h/250, (h%250)+1),
			User:     "deploy",
			Port:     22,
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		mgr, err := Load(dir)
		if err != nil {
			b.Fatalf("Load: %v", err)
		}
		if _, err := mgr.UpsertHostsBatch(nil, hosts, true, false); err != nil {
			b.Fatalf("UpsertHostsBatch: %v", err)
		}
	}
}
