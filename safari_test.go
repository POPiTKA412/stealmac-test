package main

import (
    "bytes"
    "os"
    "testing"
)

func TestSafariCookies(t *testing.T) {
    b, err := os.ReadFile("testdata/sample.binarycookies")
    if err != nil {
        t.Fatal(err)
    }
    var buf bytes.Buffer
    if n := parseSafariCookies(b, &buf); n != 2 {
        t.Fatalf("got %d", n)
    }
    out := buf.String()
    if !bytes.Contains([]byte(out), []byte("example.com")) || !bytes.Contains([]byte(out), []byte("zzz")) {
        t.Fatal(out)
    }
    t.Log("\n" + out)
}