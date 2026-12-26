// Command checkhardening fails when a built binary is missing the compile-time
// hardening expected of a release. It reads ELF, PE and Mach-O files, so builds
// for every target can be checked from any host.
package main

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: checkhardening binary...")
		os.Exit(2)
	}
	failed := false
	for _, path := range os.Args[1:] {
		if err := check(path); err != nil {
			fmt.Fprintf(os.Stderr, "%s: not hardened:\n%v\n", path, err)
			failed = true
			continue
		}
		fmt.Printf("%s: hardened\n", path)
	}
	if failed {
		os.Exit(1)
	}
}

func check(path string) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return err
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}

	var problems []error
	require := func(ok bool, problem string) {
		if !ok {
			problems = append(problems, errors.New("  "+problem))
		}
	}
	require(settings["-trimpath"] == "true", "local build paths are embedded (-trimpath)")
	require(settings["CGO_ENABLED"] == "0", "cgo is enabled (CGO_ENABLED=0)")

	switch settings["GOOS"] {
	case "linux":
		err = checkELF(path, require)
	case "windows":
		err = checkPE(path, require)
	case "darwin":
		err = checkMachO(path, require)
	default:
		err = fmt.Errorf("unsupported target %q", settings["GOOS"])
	}
	return errors.Join(append(problems, err)...)
}

func checkELF(path string, require func(bool, string)) error {
	file, err := elf.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
	}()

	relro, stackProtected, writableCode := false, false, false
	for _, program := range file.Progs {
		writableAndExecutable := program.Flags&elf.PF_W != 0 && program.Flags&elf.PF_X != 0
		switch program.Type { //nolint:exhaustive // Only these segments matter.
		case elf.PT_GNU_RELRO:
			relro = true
		case elf.PT_GNU_STACK:
			stackProtected = program.Flags&elf.PF_X == 0
		case elf.PT_LOAD:
			writableCode = writableCode || writableAndExecutable
		}
	}
	flags, err := file.DynValue(elf.DT_FLAGS)
	if err != nil {
		return err
	}
	bindNow := len(flags) > 0 && elf.DynFlag(flags[0])&elf.DF_BIND_NOW != 0 //nolint:gosec // The flags fit in 32 bits.

	require(file.Type == elf.ET_DYN, "not position independent (-buildmode=pie)")
	require(relro, "no RELRO segment")
	require(bindNow, "symbols are not bound at startup (-ldflags=-bindnow)")
	require(stackProtected, "stack is executable")
	require(!writableCode, "a segment is both writable and executable")
	return nil
}

func checkPE(path string, require func(bool, string)) error {
	file, err := pe.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
	}()

	header, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return errors.New("not a 64-bit executable")
	}
	require(header.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0, "ASLR is disabled")
	require(header.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0, "high-entropy ASLR is disabled")
	require(header.DllCharacteristics&pe.IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0, "DEP is disabled")
	return nil
}

func checkMachO(path string, require func(bool, string)) error {
	file, err := macho.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
	}()

	require(file.Flags&macho.FlagPIE != 0, "not position independent (-buildmode=pie)")
	require(file.Flags&macho.FlagAllowStackExecution == 0, "stack is executable")
	return nil
}
