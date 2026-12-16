//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/Chinachani/567bot-releases/internal/bundle"
)

var usage = errors.New(`567release pack 构建目录 新包目录 0.1.0-dev.序号 架构（标准输入为 32 字节种子）
567release export 已签包目录 新归档.tar.gz 版本 架构 可信公钥
567release import 归档路径 私有目录 版本 架构 可信公钥 归档SHA256
567release fetch HTTPS直达地址 私有目录 版本 架构 可信公钥 归档SHA256
567release verify 包目录 预期版本 架构 可信公钥
567release current 私有目录 预期版本 架构 可信公钥
567release select|rollback 私有目录 原版本 目标版本 架构 可信公钥
567release run 私有目录 预期版本 架构 可信公钥 清单SHA256 567bot|567bot-launcher|onebot11 [程序参数...]
请独立核对公钥、归档和清单 SHA256。fetch 按 BOT567_PROXY 下载，导入后仍需明确选择版本。run 启动的程序可按其配置联网。`)

func transfer(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] == "export" && len(args) != 6) || (args[0] != "export" && len(args) != 7) {
		return usage
	}
	raw, err := hex.DecodeString(args[5])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return usage
	}
	pub := ed25519.PublicKey(raw)
	var result bundle.Receipt
	switch args[0] {
	case "export":
		result, err = bundle.Export(args[1], args[2], args[3], args[4], pub)
	case "import":
		result, err = bundle.Import(args[1], args[2], args[3], args[4], pub, args[6])
	case "fetch":
		var proxy *string
		if value, ok := os.LookupEnv("BOT567_PROXY"); ok {
			proxy = &value
		}
		result, err = bundle.Fetch(context.Background(), args[1], args[2], args[3], args[4], pub, args[6], proxy)
	default:
		return usage
	}
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return errors.New("回执输出失败，请先核对归档或已导入的目录")
	}
	return nil
}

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
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		fmt.Println(usage)
		return
	}
	if len(args) > 0 && args[0] == "run" {
		fmt.Fprintln(os.Stderr, launch(args[1:]))
		os.Exit(1)
	}
	if len(args) > 0 && (args[0] == "export" || args[0] == "import" || args[0] == "fetch") {
		if err := transfer(args, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := run(args, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("开发包校验通过")
}
