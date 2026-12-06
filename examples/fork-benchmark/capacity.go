package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type capacity struct {
	Model     string   `json:"cpu_model"`
	Kernel    string   `json:"kernel"`
	Affinity  []int    `json:"cpu_ids"`
	Quotas    []string `json:"visible_cpu_max"`
	Effective float64  `json:"effective_cpus"`
}

func field(data, name string) string {
	for _, line := range strings.Split(data, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func readCapacity() (capacity, error) {
	var info capacity
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return info, err
	}
	for _, span := range strings.Split(field(string(status), "Cpus_allowed_list"), ",") {
		first, last, ranged := strings.Cut(span, "-")
		lo, err := strconv.Atoi(first)
		if err != nil || lo < 0 {
			return info, errors.New("invalid Linux CPU affinity")
		}
		hi := lo
		if ranged {
			hi, err = strconv.Atoi(last)
			if err != nil || hi < lo || hi-lo >= 1<<16 {
				return info, errors.New("invalid Linux CPU range")
			}
		}
		for cpu := lo; cpu <= hi; cpu++ {
			info.Affinity = append(info.Affinity, cpu)
		}
	}
	info.Effective = float64(len(info.Affinity))
	cpuinfo, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return info, err
	}
	info.Model = field(string(cpuinfo), "model name")
	if info.Model == "" {
		info.Model = field(string(cpuinfo), "CPU part")
	}
	kernel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return info, err
	}
	info.Kernel = strings.TrimSpace(string(kernel))
	// Resolve the visible v2 membership and walk every enclosing quota. A
	// container namespace can hide ancestors, so the host is checked as well.
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return info, err
	}
	var cg string
	for _, line := range strings.Split(string(membership), "\n") {
		if path, ok := strings.CutPrefix(line, "0::/"); ok {
			if path != "" && !filepath.IsLocal(path) {
				return info, errors.New("unresolvable cgroup namespace")
			}
			cg = filepath.Join("/sys/fs/cgroup", path)
		}
	}
	if cg == "" {
		return info, errors.New("Linux cgroup v2 is required")
	}
	if _, err := os.Stat(filepath.Join(cg, "cgroup.procs")); err != nil {
		return info, fmt.Errorf("unavailable CPU cgroup: %w", err)
	}
	for dir := cg; ; dir = filepath.Dir(dir) {
		data, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
		if err == nil {
			raw := strings.TrimSpace(string(data))
			parts := strings.Fields(raw)
			if len(parts) != 2 {
				return info, errors.New("invalid cgroup cpu.max")
			}
			period, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil || period == 0 {
				return info, errors.New("invalid cgroup CPU period")
			}
			if parts[0] != "max" {
				quota, err := strconv.ParseUint(parts[0], 10, 64)
				if err != nil || quota == 0 {
					return info, errors.New("invalid cgroup CPU quota")
				}
				info.Effective = math.Min(info.Effective, float64(quota)/float64(period))
			}
			info.Quotas = append(info.Quotas, raw)
		} else if !errors.Is(err, os.ErrNotExist) {
			return info, err
		}
		if dir == "/sys/fs/cgroup" {
			break
		}
	}
	return info, nil
}
