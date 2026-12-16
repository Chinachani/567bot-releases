//go:build linux

package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"regexp"
	"strings"

	"github.com/Chinachani/567bot-releases/internal/bundle"
)

func launch(args []string) error {
	if len(args) < 6 {
		return usage
	}
	key, err := hex.DecodeString(args[3])
	if err != nil || len(key) != ed25519.PublicKeySize {
		return usage
	}
	return bundle.Launch(args[0], args[1], args[2], key, args[4], args[5:], serviceEnvironment(args[5:], os.Environ()))
}

var accountVar = regexp.MustCompile(`^BOT567_(` +
	`QQ_OFFICIAL_[1-9][0-9]{0,19}_(SECRET|PROXY)|` +
	`TELEGRAM_[1-9][0-9]{0,19}_(TOKEN|PROXY)|` +
	`(QQ_OFFICIAL|TELEGRAM|ONEBOT_V11)_[1-9][0-9]{0,19}_(MENU_KEY|STATE_KEY))$`)

// A service manager should already provide a separate environment per unit.
// Further narrow it by program. The fleet manager owns all of its accounts
// and builds a second, per-account allowlist when spawning each child.
func serviceEnvironment(argv, environ []string) []string {
	allowed := map[string]bool{
		"LANG": true, "TZ": true, "GOMAXPROCS": true, "GOMEMLIMIT": true, "GOGC": true,
	}
	add := func(names ...string) {
		for _, name := range names {
			allowed[name] = true
		}
	}
	group := false
	switch argv[0] {
	case "onebot11":
		add("ONEBOT_TOKEN")
	case "567bot-launcher":
		add("BOT567_IMAGE_PROOFS")
	case "567bot":
		if len(argv) < 2 {
			break
		}
		add("SSL_CERT_FILE", "SSL_CERT_DIR")
		switch argv[1] {
		case "fleet", "admin":
			group = true
			add("BOT567_PROXY", "BOT567_FLEET_PROXY_KEY", "BOT567_VAULT_DIR", "BOT567_VAULT_KEY_FILE",
				"BOT567_LAUNCHER_UID", "BOT567_IMAGE_PROOFS")
		case "qq", "qq-text", "qq-ws", "qq-ws-text", "telegram", "telegram-basic", "telegram-text", "onebot":
			add("BOT567_PROFILE", "BOT567_PROXY_MODE", "BOT567_MENU_KEY", "BOT567_STATE_KEY",
				"BOT567_IDENTITY_DIR", "BOT567_LAUNCHER_UID", "BOT567_IMAGE_PROOFS")
			if len(argv) > 2 && argv[1] != "onebot" {
				add("BOT567_PROXY")
				if strings.HasPrefix(argv[1], "qq") {
					add("QQ_APP_SECRET", "BOT567_QQ_OFFICIAL_"+argv[2]+"_PROXY")
				} else {
					add("TELEGRAM_BOT_TOKEN", "BOT567_TELEGRAM_"+argv[2]+"_PROXY")
				}
			}
		case "ledger":
			add("BOT567_LEDGER_KEY")
		case "market":
			add("BOT567_PROXY")
		case "plugin", "demo":
			add("BOT567_LAUNCHER_UID", "BOT567_IMAGE_PROOFS", "BOT567_STATE_KEY", "BOT567_MENU_KEY")
		}
	}
	var filtered []string
	for _, item := range environ {
		name, _, ok := strings.Cut(item, "=")
		if ok && (allowed[name] || group && accountVar.MatchString(name)) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}
