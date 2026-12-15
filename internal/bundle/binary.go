package bundle

import (
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"os"
	"regexp"
	"strings"
)

var releaseGoVersion = regexp.MustCompile(`^go1\.[1-9][0-9]*\.(0|[1-9][0-9]*)$`)

// inspectBinary reads the caller's file in place, preserving its offset and ownership.
func inspectBinary(file *os.File, name, arch string) (toolchain string, err error) {
	image, err := elf.NewFile(file)
	if err != nil {
		return "", errors.New("invalid ELF executable")
	}
	defer image.Close()
	if err := checkBinaryELF(image, arch); err != nil {
		return "", err
	}

	info, err := buildinfo.Read(file)
	if err != nil {
		return "", errors.New("missing or invalid Go build information")
	}
	if err := checkBinaryBuild(info, name, arch); err != nil {
		return "", err
	}
	return info.GoVersion, nil
}

func checkBinaryBuild(info *buildinfo.BuildInfo, name, arch string) error {
	var module string
	switch name {
	case "567bot", "567bot-launcher", "567bot-relay":
		module = "github.com/Chinachani/567Bot"
	case "onebot11":
		module = "github.com/Chinachani/567bot-adapters"
	default:
		return errors.New("unsupported binary name")
	}
	if info.Main.Path != module || info.Path != module+"/cmd/"+name {
		return errors.New("unexpected Go module or main package")
	}
	if !releaseGoVersion.MatchString(info.GoVersion) {
		return errors.New("expected a release Go toolchain")
	}

	// Development rehearsals may include vcs.modified=true.
	settings := make(map[string]string, len(info.Settings))
	for _, setting := range info.Settings {
		if _, exists := settings[setting.Key]; exists {
			return errors.New("duplicate Go build setting")
		}
		settings[setting.Key] = setting.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != arch {
		return errors.New("unexpected Go target platform")
	}
	if settings["-compiler"] != "gc" || settings["-buildmode"] != "exe" {
		return errors.New("expected a Go gc executable")
	}
	if settings["CGO_ENABLED"] != "0" || settings["-trimpath"] != "true" {
		return errors.New("expected CGO_ENABLED=0 and -trimpath")
	}
	return nil
}

func checkBinaryELF(image *elf.File, arch string) error {
	var machine elf.Machine
	switch arch {
	case "amd64":
		machine = elf.EM_X86_64
	case "arm64":
		machine = elf.EM_AARCH64
	default:
		return errors.New("unsupported binary architecture")
	}
	if image.Type != elf.ET_EXEC || image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Machine != machine {
		return errors.New("unexpected ELF type or architecture")
	}
	if image.OSABI != elf.ELFOSABI_NONE && image.OSABI != elf.ELFOSABI_LINUX {
		return errors.New("unexpected ELF OS ABI")
	}

	var executableEntry bool
	for _, prog := range image.Progs {
		switch prog.Type {
		case elf.PT_INTERP, elf.PT_DYNAMIC:
			return errors.New("expected a statically linked ELF executable")
		case elf.PT_LOAD:
			if prog.Flags&elf.PF_X != 0 && image.Entry >= prog.Vaddr && image.Entry-prog.Vaddr < prog.Filesz {
				executableEntry = true
			}
		}
	}
	if !executableEntry || image.Section(".go.buildinfo") == nil {
		return errors.New("incomplete Go ELF executable")
	}
	for _, section := range image.Sections {
		switch section.Type {
		case elf.SHT_DYNAMIC, elf.SHT_DYNSYM:
			return errors.New("unexpected dynamic ELF section")
		case elf.SHT_SYMTAB:
			return errors.New("expected a stripped ELF executable")
		}
		name := section.Name
		if strings.HasPrefix(name, ".debug") || strings.HasPrefix(name, ".zdebug") ||
			strings.HasPrefix(name, ".gnu_debug") || strings.HasPrefix(name, ".stab") || name == ".gdb_index" {
			return errors.New("unexpected ELF debugging data")
		}
	}
	return nil
}
