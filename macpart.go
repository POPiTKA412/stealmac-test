package main

import (
    "archive/zip"
    "io"
    "os"
    "path/filepath"
    "sort"
    "strings"
)

func zipPart(src, dst string, mod, idx int) string {
    var paths []string
    filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
        if err != nil || fi.IsDir() {
            return nil
        }
        if strings.HasSuffix(strings.ToLower(fi.Name()), "stl.log") {
            return nil
        }
        paths = append(paths, p)
        return nil
    })
    size := map[string]int64{}
    for _, p := range paths {
        if st, e := os.Stat(p); e == nil {
            size[p] = st.Size()
        }
    }
    sort.SliceStable(paths, func(a, b int) bool { return size[paths[a]] > size[paths[b]] })
    keep := paths[:0]
    for n, p := range paths {
        if n%mod == idx {
            keep = append(keep, p)
        }
    }
    f, err := os.Create(dst)
    if err != nil {
        return ""
    }
    zw := zip.NewWriter(f)
    for _, p := range keep {
        rel, e := filepath.Rel(src, p)
        if e != nil {
            continue
        }
        hdr := &zip.FileHeader{Name: rel, Method: zip.Deflate}
        w, e := zw.CreateHeader(hdr)
        if e != nil {
            continue
        }
        in, e := os.Open(p)
        if e != nil {
            continue
        }
        io.Copy(w, in)
        in.Close()
    }
    zw.Close()
    f.Close()
    return dst
}