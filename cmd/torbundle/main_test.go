package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

type fixture struct {
	path string
	body string
}

func fixtureArchive(t *testing.T, members []fixture) (string,bundle) {
	t.Helper()
	var buf bytes.Buffer
	gz:=gzip.NewWriter(&buf)
	w:=tar.NewWriter(gz)
	for _,f:=range members {
		if err:=w.WriteHeader(&tar.Header{Name:f.path,Mode:0755,Size:int64(len(f.body))});err!=nil{t.Fatal(err)}
		if _,err:=w.Write([]byte(f.body));err!=nil{t.Fatal(err)}
	}
	if err:=w.Close();err!=nil{t.Fatal(err)}
	if err:=gz.Close();err!=nil{t.Fatal(err)}
	p:=filepath.Join(t.TempDir(),"fixture.tar.gz")
	if err:=os.WriteFile(p,buf.Bytes(),0600);err!=nil{t.Fatal(err)}
	h:=sha256.Sum256(buf.Bytes())
	return p,bundle{"macos-aarch64",hex.EncodeToString(h[:])}
}

func TestRejectArchivePaths(t *testing.T) {
	for _,raw:=range []string{"/outside","../outside","tor/../outside","C:/Windows/target","tor\\outside"} {
		if _,err:=memberPath(raw);err==nil{t.Errorf("accepted unsafe archive member %q",raw)}
	}
	p,err:=memberPath("./tor/tor")
	if p!="tor/tor" || err!=nil{t.Fatal(p,err)}
}

func TestVerifiedBundleInstallAndRollback(t *testing.T) {
	entries:=[]fixture{{"./tor/tor","tor-program"},{"./tor/dependency","library"},{"./data/geoip","v4"},{"./data/geoip6","v6"}}
	src,release:=fixtureArchive(t,entries)
	out:=filepath.Join(t.TempDir(),"tor-bundle")
	bad:=release;bad.hash="invalid"
	if err:=install(src,out,bad);err==nil{t.Fatal("invalid digest accepted")}
	if _,err:=os.Stat(out);!os.IsNotExist(err){t.Fatal("invalid download produced an output")}
	if err:=install(src,out,release);err!=nil{t.Fatal(err)}
	if err:=install(src,out,release);err!=nil{t.Fatal("rebuild failed",err)}
	foreign:=filepath.Join(out,"user-file")
	if err:=os.WriteFile(foreign,[]byte("mine"),0600);err!=nil{t.Fatal(err)}
	if err:=install(src,out,release);err==nil{t.Fatal("reused directory with user files")}
	if got,_:=os.ReadFile(foreign);string(got)!="mine"{t.Fatal("existing files changed")}
	invalid,release2:=fixtureArchive(t,[]fixture{{"./tor/tor","staged"},{"../outside","bad"}})
	second:=filepath.Join(t.TempDir(),"tor-bundle")
	if err:=install(invalid,second,release2);err==nil{t.Fatal("unsafe archive installed")}
	if _,err:=os.Stat(second);!os.IsNotExist(err){t.Fatal("partial installation visible")}
}
