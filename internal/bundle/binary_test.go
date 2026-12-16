package bundle

import (
	"debug/buildinfo"
	"debug/elf"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestInspectBinaryExisting(t *testing.T) {
	dir := os.Getenv("BOT567_TEST_BIN")
	if dir == "" {
		t.Skip("set BOT567_TEST_BIN to check existing Linux binaries")
	}
	for _, name := range []string{"567bot", "567bot-launcher", "567bot-relay", "onebot11"} {
		t.Run(name, func(t *testing.T) {
			file, err := os.Open(filepath.Join(dir, name))
			if err != nil {
				t.Fatal("cannot open binary fixture")
			}
			defer file.Close()
			info, err := buildinfo.Read(file)
			if err != nil {
				t.Fatal("cannot read fixture build information")
			}
			arch, otherArch := "amd64", "arm64"
			for _, setting := range info.Settings {
				if setting.Key == "GOARCH" && setting.Value == "arm64" {
					arch, otherArch = otherArch, arch
				}
			}
			if _, err := file.Seek(7, io.SeekStart); err != nil {
				t.Fatal("cannot seek fixture")
			}
			version, err := inspectBinary(file, name, arch)
			if err != nil || version != info.GoVersion {
				t.Fatalf("unexpected inspection result: %v", err)
			}
			if version, err := inspectBinary(file, name, otherArch); err == nil || version != "" {
				t.Error("accepted mismatched architecture")
			}
			wrongName := "567bot"
			if name == wrongName {
				wrongName = "567bot-launcher"
			}
			if version, err := inspectBinary(file, wrongName, arch); err == nil || version != "" {
				t.Error("accepted mismatched main package")
			}
			if pos, err := file.Seek(0, io.SeekCurrent); err != nil || pos != 7 {
				t.Error("inspection closed or repositioned the caller's file")
			}
		})
	}
}

func TestInspectBinaryInvalidFile(t *testing.T) {
	// Keep the compiled suite runnable on an isolated host without sources.
	path := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(path, []byte("not an executable"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	version, err := inspectBinary(file, "567bot", "amd64")
	if err == nil || version != "" || strings.Contains(err.Error(), file.Name()) {
		t.Error("expected a sanitized error for a non-ELF input")
	}
}

func TestBinaryBuildMetadata(t *testing.T) {
	const core = "github.com/Chinachani/567Bot"
	const adapters = "github.com/Chinachani/567bot-adapters"
	info := &buildinfo.BuildInfo{
		GoVersion: "go1.27.5",
		Main:      debug.Module{Path: core},
		Path:      core + "/cmd/567bot",
		Settings: []debug.BuildSetting{
			{Key: "GOARCH", Value: "arm64"}, {Key: "GOOS", Value: "linux"},
			{Key: "-compiler", Value: "gc"}, {Key: "-buildmode", Value: "exe"},
			{Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"},
		},
	}
	for _, tc := range []struct{ name, module, path string }{
		{"567bot", core, core + "/cmd/567bot"},
		{"567bot-launcher", core, core + "/cmd/567bot-launcher"},
		{"567bot-relay", core, core + "/cmd/567bot-relay"},
		{"onebot11", adapters, adapters + "/cmd/onebot11"},
	} {
		candidate := *info
		candidate.Main.Path, candidate.Path = tc.module, tc.path
		if err := checkBinaryBuild(&candidate, tc.name, "arm64"); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for i, setting := range info.Settings {
		candidate := *info
		candidate.Settings = append([]debug.BuildSetting(nil), info.Settings...)
		candidate.Settings[i].Value = "private-value"
		if err := checkBinaryBuild(&candidate, "567bot", "arm64"); err == nil || strings.Contains(err.Error(), "private-value") {
			t.Errorf("expected sanitized rejection for invalid %s", setting.Key)
		}
		candidate.Settings = append(candidate.Settings, setting)
		if err := checkBinaryBuild(&candidate, "567bot", "arm64"); err == nil {
			t.Errorf("accepted conflicting %s", setting.Key)
		}
		candidate.Settings = append(candidate.Settings[:i], info.Settings[i+1:]...)
		if err := checkBinaryBuild(&candidate, "567bot", "arm64"); err == nil {
			t.Errorf("accepted missing %s", setting.Key)
		}
	}
	info.Settings = append(info.Settings, debug.BuildSetting{Key: "vcs.modified", Value: "true"})
	if err := checkBinaryBuild(info, "567bot", "arm64"); err != nil {
		t.Errorf("development rehearsal: %v", err)
	}
	for _, version := range []string{"", "devel go1.28", "go1.27", "go1.27rc1", "go1.27beta2", "go1.27.5-custom", "go1.27.05"} {
		candidate := *info
		candidate.GoVersion = version
		if err := checkBinaryBuild(&candidate, "567bot", "arm64"); err == nil {
			t.Errorf("accepted toolchain %q", version)
		}
	}
	for _, tc := range []struct{ name, module, path string }{
		{"unknown", core, core + "/cmd/unknown"},
		{"567bot", adapters, info.Path},
		{"567bot", core, info.Path + "-launcher"},
		{"onebot11", core, core + "/cmd/onebot11"},
	} {
		candidate := *info
		candidate.Main.Path, candidate.Path = tc.module, tc.path
		if err := checkBinaryBuild(&candidate, tc.name, "arm64"); err == nil {
			t.Errorf("accepted incorrect module or package for %s", tc.name)
		}
	}
}

func TestBinaryELF(t *testing.T) {
	image := &elf.File{
		FileHeader: elf.FileHeader{Type: elf.ET_EXEC, Class: elf.ELFCLASS64, Data: elf.ELFDATA2LSB, Machine: elf.EM_AARCH64, Entry: 0x1000},
		Progs:      []*elf.Prog{{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_X, Vaddr: 0x1000, Filesz: 64}}},
		Sections:   []*elf.Section{{SectionHeader: elf.SectionHeader{Name: ".go.buildinfo"}}},
	}
	if err := checkBinaryELF(image, "arm64"); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "386", ""} {
		if err := checkBinaryELF(image, arch); err == nil {
			t.Errorf("accepted ARM64 image for %q", arch)
		}
	}
	for _, typ := range []elf.ProgType{elf.PT_INTERP, elf.PT_DYNAMIC} {
		candidate := *image
		candidate.Progs = append(image.Progs, &elf.Prog{ProgHeader: elf.ProgHeader{Type: typ}})
		if err := checkBinaryELF(&candidate, "arm64"); err == nil {
			t.Errorf("accepted %s", typ)
		}
	}
	for _, header := range []elf.SectionHeader{
		{Type: elf.SHT_SYMTAB}, {Type: elf.SHT_DYNSYM}, {Type: elf.SHT_DYNAMIC},
		{Name: ".debug_info"}, {Name: ".zdebug_line"}, {Name: ".gnu_debuglink"},
	} {
		candidate := *image
		candidate.Sections = append(image.Sections, &elf.Section{SectionHeader: header})
		if err := checkBinaryELF(&candidate, "arm64"); err == nil {
			t.Errorf("accepted section %s %s", header.Type, header.Name)
		}
	}
	image.Entry += 64
	if err := checkBinaryELF(image, "arm64"); err == nil {
		t.Error("accepted entry outside executable segment")
	}
}
