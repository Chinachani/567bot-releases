//go:build linux

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestLaunchEnvironment(t *testing.T) {
	const (
		groupSecret = "BOT567_QQ_OFFICIAL_123_SECRET=sample"
		proxy       = "BOT567_TELEGRAM_456_PROXY=manual"
		common      = "GOMAXPROCS=1"
		core        = "BOT567_PROFILE=compact"
	)
	env := []string{
		"QQ_APP_SECRET=sample", "TELEGRAM_BOT_TOKEN=sample", "ONEBOT_TOKEN=sample", common, core,
		groupSecret, proxy, "BOT567_IMAGE_PROOFS=path", "BOT567_VAULT_DIR=path", "BOT567_LEDGER_KEY=sample",
		"BOT567_TEST_SECRET=sample", "BOT567_FLEET_CHILD=resume", "BOT567_ONEBOT_V11_1_TOKEN=sample",
		"BOT567_QQ_OFFICIAL_123_TOKEN=sample", "BOT567_TELEGRAM_456_SECRET=sample", "HTTP_PROXY=ignored",
		"BOT567_BAD", "PATH=untrusted", "BOT567_TELEGRAM_other_PROXY=sample",
	}
	for _, tc := range []struct {
		cmd  string
		want []string
	}{
		{"567bot version", []string{common}},
		{"567bot qq-ws 123", []string{"QQ_APP_SECRET=sample", common, core, "BOT567_IMAGE_PROOFS=path"}},
		{"567bot telegram-basic 456", []string{"TELEGRAM_BOT_TOKEN=sample", common, core, proxy, "BOT567_IMAGE_PROOFS=path"}},
		{"567bot telegram 457", []string{"TELEGRAM_BOT_TOKEN=sample", common, core, "BOT567_IMAGE_PROOFS=path"}},
		{"567bot fleet run", []string{common, groupSecret, proxy, "BOT567_IMAGE_PROOFS=path", "BOT567_VAULT_DIR=path"}},
		{"567bot ledger", []string{common, "BOT567_LEDGER_KEY=sample"}},
		{"567bot onebot", []string{common, core, "BOT567_IMAGE_PROOFS=path"}},
		{"567bot-launcher", []string{common, "BOT567_IMAGE_PROOFS=path"}},
		{"onebot11", []string{"ONEBOT_TOKEN=sample", common}},
	} {
		if got := serviceEnvironment(strings.Fields(tc.cmd), env); !slices.Equal(got, tc.want) {
			t.Error("wrong environment for", tc.cmd)
		}
	}
}

func TestLaunchUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"dir"}, {"dir", "version", "arch", "invalid", "pin", "567bot"}} {
		if launch(args) != usage {
			t.Error("expected usage")
		}
	}
}
