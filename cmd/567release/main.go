//go:build linux

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/Chinachani/567bot-releases/internal/bundle"
)

var usage = errors.New("用法：567release pack 构建目录 新包目录 0.1.0-dev.序号 架构（标准输入为 32 字节种子） | verify 包目录 预期版本 架构 可信公钥十六进制 | current 私有目录 预期版本 架构 可信公钥十六进制 | select/rollback 私有目录 原版本 目标版本 架构 可信公钥十六进制")

func run(args []string, in *os.File) error {
	if len(args) == 6 && (args[0] == "select" || args[0] == "rollback") {
		key, err := hex.DecodeString(args[5])
		if err != nil || len(key) != ed25519.PublicKeySize {
			return usage
		}
		return bundle.Select(args[1], args[2], args[3], args[4], ed25519.PublicKey(key), args[0] == "rollback")
	}
	if len(args) != 5 {
		return usage
	}
	switch args[0] {
	case "pack":
		info, err := in.Stat()
		if err != nil {
			return usage
		}
		if info.Mode().IsRegular() {
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Mode().Perm()&0077 != 0 {
				return usage
			}
		} else if info.Mode()&os.ModeNamedPipe == 0 {
			return usage
		}
		seed, err := io.ReadAll(io.LimitReader(in, ed25519.SeedSize+1))
		defer clear(seed)
		if err != nil || len(seed) != ed25519.SeedSize {
			return usage
		}
		return bundle.Pack(args[1], args[2], args[3], args[4], seed)
	case "verify", "current":
		key, err := hex.DecodeString(args[4])
		if err != nil || len(key) != ed25519.PublicKeySize {
			return usage
		}
		if args[0] == "current" {
			return bundle.Current(args[1], args[2], args[3], ed25519.PublicKey(key))
		}
		return bundle.Verify(args[1], args[2], args[3], ed25519.PublicKey(key))
	default:
		return usage
	}
}

func main() {
	if err := run(os.Args[1:], os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("开发包校验通过")
}
