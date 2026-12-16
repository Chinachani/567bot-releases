//go:build linux

package bundle

import (
	"crypto/ed25519"
	"errors"
	"os"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

var errLaunch = errors.New("启动未完成，请核对本机架构、程序名、文件属主、执行权限和系统支持")

// Launch replaces this process with a host program from the selected build.
// The plugin relay must only be started inside its isolated worker image.
func Launch(store, expected, arch string, pub ed25519.PublicKey, pin string, argv, env []string) error {
	if arch != runtime.GOARCH || !validDigest(pin) || len(argv) == 0 {
		return errLaunch
	}
	switch argv[0] {
	case "567bot", "567bot-launcher", "onebot11":
	default:
		return errLaunch
	}
	return withSelected(store, expected, arch, pub, pin, argv[0], func(f *os.File) error {
		var st unix.Stat_t
		if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) ||
			st.Mode&07777 != 0755 || st.Nlink != 1 {
			return errLaunch
		}
		// Keep stdio and the service PID. Never pass inherited control sockets,
		// directory locks or open credentials into the service.
		path := "/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil ||
			unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC) != nil {
			return errLaunch
		}
		// Successful exec never returns. Do not retry using a mutable pathname.
		_ = unix.Exec(path, argv, env)
		runtime.KeepAlive(f)
		return errLaunch
	})
}
