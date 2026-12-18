package main

import (
	"encoding/hex"
	"hash/crc32"
	"os"
	"regexp"
	"strings"
)

var reSpend = regexp.MustCompile(`(?i)(?:secret|private) (?:spend|spending) key:\s*([0-9a-fA-F]{64})`)
var mnSeen = map[string]bool{}

func bat(b []byte, i int) byte {
	if i < len(b) {
		return b[i]
	}
	return 0
}

func mnFromSpend(k []byte) string {
	if len(k) != 32 || len(mnWords) < 1626 {
		return ""
	}
	out := make([]string, 0, 25)
	for i := 0; i < 36; i += 3 {
		v := int(bat(k, i)) | int(bat(k, i+1))<<8 | int(bat(k, i+2))<<16
		out = append(out, mnWords[v%1626], mnWords[(v/1626)%1626])
	}
	cs := crc32.ChecksumIEEE([]byte(strings.Join(out, "")))
	out = append(out, out[cs%24])
	return strings.Join(out, " ")
}

func moneroSeed(p, dst string) bool {
	b, e := os.ReadFile(p)
	if e != nil {
		return false
	}
	m := reSpend.FindStringSubmatch(string(b))
	if m == nil {
		return false
	}
	k, e := hex.DecodeString(m[1])
	if e != nil {
		return false
	}
	ph := mnFromSpend(k)
	if ph == "" {
		return false
	}
	sdWrite(dst, p, "monero25", ph)
	return true
}
