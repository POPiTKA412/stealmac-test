package main

import (
    "database/sql"
    "os"
    "path/filepath"
)

func openDB(p string) *sql.DB {
    db, err := sql.Open("sqlite", "file:"+p)
    if err != nil {
        return nil
    }
    if err := db.Ping(); err != nil {
        db.Close()
        return nil
    }
    return db
}

func copyTo(src, dstDir string) (string, bool) {
    if err := os.MkdirAll(dstDir, 0o755); err != nil {
        return "", false
    }
    dst := filepath.Join(dstDir, filepath.Base(src))
    b, err := os.ReadFile(src)
    if err != nil {
        return "", false
    }
    if err := os.WriteFile(dst, b, 0o644); err != nil {
        return "", false
    }
    for _, s := range []string{"-wal", "-shm"} {
        if x, e := os.ReadFile(src + s); e == nil {
            os.WriteFile(dst+s, x, 0o644)
        }
    }
    return dst, true
}

func abeMaster(b []byte) []byte { return nil }