package ui

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"testing"
)

var tsExportFuncRe = regexp.MustCompile(`(?m)^export function ([A-Za-z0-9_]+)\(`)

func TestBindingsMatchGoServices(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	bindingsDir := filepath.Clean(filepath.Join(wd, "..", "..", "frontend", "bindings", "github.com", "nova-jb-dev", "RecordReport", "internal", "ui"))

	services := []struct {
		svc    any
		tsFile string
	}{
		{&DashboardService{}, "dashboardservice.ts"},
		{&CheckService{}, "checkservice.ts"},
		{&DomainService{}, "domainservice.ts"},
		{&ReportService{}, "reportservice.ts"},
		{&SettingsService{}, "settingsservice.ts"},
	}

	for _, item := range services {
		rt := reflect.TypeOf(item.svc)
		var goMethods []string
		for i := 0; i < rt.NumMethod(); i++ {
			m := rt.Method(i)
			if m.IsExported() {
				goMethods = append(goMethods, m.Name)
			}
		}
		sort.Strings(goMethods)

		tsPath := filepath.Join(bindingsDir, item.tsFile)
		// #nosec G304 -- reading generated Wails bindings inside repository.
		raw, err := os.ReadFile(tsPath)
		if err != nil {
			t.Fatalf("missing generated binding file %s (run wails3 generate bindings -ts -d frontend/bindings): %v", tsPath, err)
		}

		matches := tsExportFuncRe.FindAllStringSubmatch(string(raw), -1)
		var tsMethods []string
		for _, m := range matches {
			tsMethods = append(tsMethods, m[1])
		}
		sort.Strings(tsMethods)

		if !reflect.DeepEqual(goMethods, tsMethods) {
			t.Fatalf("generated bindings in %s are out of date with Go service %s:\nGo: %v\nTS: %v", item.tsFile, rt.Elem().Name(), goMethods, tsMethods)
		}
	}
}
