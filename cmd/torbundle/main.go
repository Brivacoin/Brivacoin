// Command torbundle stages the native Tor Expert Bundle next to Brivacoin.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const version = "16.0.3"
const releaseBase = "https://archive.torproject.org/tor-package-archive/torbrowser/" + version + "/"
const maxArchive int64 = 192 << 20
const maxExpanded int64 = 768 << 20

type bundle struct {
	platform string
	hash string
}

var bundles = map[string]bundle{
	"windows/amd64": {"windows-x86_64", "b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1"},
	"darwin/arm64": {"macos-aarch64", "0afc78ae11288edd5e5cbb6f3ca45ede0505f275aabd95ccccd620630ee59e28"},
	"darwin/amd64": {"macos-x86_64", "57b86966733bc1abf7f2aedaad95a94f4dd79517bdadf9028260f2ac97204a8a"},
	"linux/arm64": {"linux-aarch64", "4252a9635fa7c9ab65bb26568364f76adaf0b7f23a1e60448c2d855afdd3f57b"},
	"linux/amd64": {"linux-x86_64", "a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7"},
}

func main() {
	platform := flag.String("platform", runtime.GOOS+"/"+runtime.GOARCH, "target OS/architecture")
	dest := flag.String("dest", "build/bin/tor-bundle", "staging destination")
	cache := flag.String("cache", "build/tor-cache", "cache for the original release archive")
	flag.Parse()
	if err := run(*platform, *dest, *cache); err != nil {
		fmt.Fprintln(os.Stderr, "Tor runtime:",err)
		os.Exit(1)
	}
}

func run(platform, dest, cache string) error {
	if os.Getenv("BRIVACOIN_SYSTEM_TOR") == "1" {
		if platform != runtime.GOOS+"/"+runtime.GOARCH { return errors.New("system Tor requires a native build") }
		binary, err := exec.LookPath("tor")
		if err != nil { return errors.New("BRIVACOIN_SYSTEM_TOR=1 requires tor on PATH") }
		fmt.Println("Using system Tor on this computer:",binary)
		return nil
	}
	release, ok := bundles[platform]
	if !ok { return fmt.Errorf("no pinned Tor Expert Bundle for %s",platform) }
	name := "tor-expert-bundle-" + release.platform + "-" + version + ".tar.gz"
	if err := os.MkdirAll(cache,0700); err != nil { return err }
	archive := filepath.Join(cache, name)
	if _, err := os.Lstat(archive); errors.Is(err,fs.ErrNotExist) {
		if err := fetch(cache, archive, name, release.hash); err != nil { return err }
	} else if err != nil { return err }
	if err := install(archive, dest, release); err != nil { return err }
	fmt.Println("Verified Tor",version, "for",platform,"in",dest)
	return nil
}

func digest(r io.Reader) (string, error) {
	h := sha256.New()
	if _,err := io.Copy(h,r); err != nil { return "",err }
	return hex.EncodeToString(h.Sum(nil)),nil
}

func fetch(cache, archive, name, expected string) error {
	client := http.Client{Timeout: 5*time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 4 { return errors.New("unsafe release redirect") }
		return nil
	}}
	resp, err := client.Get(releaseBase + name)
	if err != nil { return fmt.Errorf("download failed: %w (offline: place the official archive at %s or use BRIVACOIN_SYSTEM_TOR=1 with tor on PATH)",err,archive) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxArchive { return fmt.Errorf("unexpected Tor download status or size: %d",resp.StatusCode) }
	f,err := os.CreateTemp(cache,".tor-download-*")
	if err != nil { return err }
	defer os.Remove(f.Name())
	defer f.Close()
	h:=sha256.New()
	n,err:=io.Copy(io.MultiWriter(f,h),io.LimitReader(resp.Body,maxArchive+1))
	if err!=nil { return err }
	if n<=0 || n>maxArchive || hex.EncodeToString(h.Sum(nil)) != expected { return errors.New("Tor archive failed size or SHA-256 verification") }
	if err:=f.Close();err!=nil {return err}
	// A no-overwrite hard link leaves any concurrently downloaded cache entry
	// intact. install verifies that entry again from its own open descriptor.
	if err := os.Link(f.Name(),archive); err != nil && !errors.Is(err,fs.ErrExist) {
		return err
	}
	return nil
}

func install(archive,dest string, release bundle) error {
	info,err:=os.Lstat(archive)
	if err!=nil{return err}
	if !info.Mode().IsRegular() || info.Size()<=0 || info.Size()>maxArchive {return errors.New("invalid cached Tor archive")}
	file,err:=os.Open(archive)
	if err!=nil{return err}
	defer file.Close()
	opened,err:=file.Stat()
	if err!=nil || !os.SameFile(info,opened) {return errors.New("Tor archive changed while opening")}
	got,err:=digest(file)
	if err!=nil{return err}
	if got!=release.hash {return errors.New("cached Tor archive SHA-256 mismatch")}
	if _,err=file.Seek(0,io.SeekStart);err!=nil{return err}
	parent:=filepath.Dir(dest)
	if err=os.MkdirAll(parent,0755);err!=nil{return err}
	stage,err:=os.MkdirTemp(parent,".tor-stage-*")
	if err!=nil{return err}
	defer os.RemoveAll(stage)
	if err=extract(file,stage);err!=nil{return err}
	name:="tor"
	if strings.HasPrefix(release.platform,"windows-"){name+=".exe"}
	for _,rel:=range []string{"tor/"+name,"data/geoip","data/geoip6"} {
		fi,err:=os.Lstat(filepath.Join(stage,filepath.FromSlash(rel)))
		if err!=nil || !fi.Mode().IsRegular() || fi.Size()==0 {return fmt.Errorf("expected Tor bundle file missing: %s",rel)}
	}
	if err=os.Chmod(filepath.Join(stage,"tor",name),0755);err!=nil{return err}
	if _,err=os.Lstat(dest);err==nil {
		// Verify an earlier build byte-for-byte without replacing user files.
		return compareTrees(stage,dest)
	} else if !errors.Is(err,fs.ErrNotExist) {return err}
	return os.Rename(stage,dest)
}

type archiveLink struct {name,target string}

func memberPath(raw string) (string,error) {
	name:=path.Clean(raw)
	if name=="." {return name,nil}
	if strings.HasPrefix(raw,"/") || strings.ContainsAny(raw,"\\:") || strings.Contains(raw,"\x00") || !fs.ValidPath(name) {return "",errors.New("invalid archive path")}
	for _,part:=range strings.Split(raw,"/") {
		if part==".." {return "",errors.New("parent traversal in archive path")}
	}
	if _,err:=filepath.Localize(name);err!=nil{return "",err}
	return name,nil
}

func extract(file io.Reader,stage string) error {
	gz,err:=gzip.NewReader(file)
	if err!=nil{return err}
	defer gz.Close()
	// Bound decompression including tar headers and PAX metadata.
	limit:=&io.LimitedReader{R:gz,N:maxExpanded+1}
	tr:=tar.NewReader(limit)
	seen:=map[string]bool{}
	var links []archiveLink
	totals:=int64(0)
	for records:=0;;records++{
		h,err:=tr.Next()
		if err==io.EOF {break}
		if err!=nil {return err}
		if records>=10000 {return errors.New("too many Tor archive members")}
		rel,err:=memberPath(h.Name)
		if err!=nil{return err}
		if rel=="." && h.Typeflag==tar.TypeDir {continue}
		if seen[rel] || rel=="." {return errors.New("duplicate Tor archive member")}
		seen[rel]=true
		dst:=filepath.Join(stage,filepath.FromSlash(rel))
		if err=os.MkdirAll(filepath.Dir(dst),0755);err!=nil{return err}
		switch h.Typeflag{
		case tar.TypeDir:
			if err=os.MkdirAll(dst,0755);err!=nil{return err}
		case tar.TypeReg,tar.TypeRegA:
			totals+=h.Size
			if h.Size<0 || h.Size>maxExpanded || totals>maxExpanded {return errors.New("Tor archive exceeds extraction limit")}
			mode:=fs.FileMode(0644)
			if h.Mode&0111!=0 {mode=0755}
			f,err:=os.OpenFile(dst,os.O_CREATE|os.O_EXCL|os.O_WRONLY,mode)
			if err!=nil{return err}
			_,writeErr:=io.CopyN(f,tr,h.Size)
			closeErr:=f.Close()
			if writeErr!=nil{return writeErr}
			if closeErr!=nil{return closeErr}
		case tar.TypeLink,tar.TypeSymlink:
			// Link only verified files inside the private stage. Materialize as
			// ordinary files so Windows never requires symlink creation rights.
			target:=h.Linkname
			if h.Typeflag==tar.TypeSymlink {
				if strings.HasPrefix(target,"/") || strings.ContainsAny(target,"\\:"){return errors.New("unsafe Tor bundle link")}
				target=path.Join(path.Dir(rel),target)
			}
			target,err=memberPath(target)
			if err!=nil{return err}
			links=append(links,archiveLink{rel,target})
		default:
			return fmt.Errorf("unsupported member type %d",h.Typeflag)
		}
	}
	if limit.N==0 {return errors.New("decompressed Tor archive exceeds limit")}
	for len(links)>0 {
		pending:=make([]archiveLink,0,len(links))
		for _,l:=range links {
			source:=filepath.Join(stage,filepath.FromSlash(l.target))
			fi,err:=os.Lstat(source)
			if errors.Is(err,fs.ErrNotExist) {pending=append(pending,l);continue}
			if err!=nil || !fi.Mode().IsRegular(){return errors.New("invalid archive link target")}
			if err=os.Link(source,filepath.Join(stage,filepath.FromSlash(l.name)));err!=nil{return err}
		}
		if len(pending)==len(links){return errors.New("unresolved archive links")}
		links=pending
	}
	return nil
}

func compareTrees(stage,dest string) error {
	count:=0
	err:=filepath.WalkDir(stage,func(p string,d fs.DirEntry,err error)error{
		if err!=nil{return err}
		rel,err:=filepath.Rel(stage,p)
		if err!=nil{return err}
		target:=filepath.Join(dest,rel)
		fi,err:=os.Lstat(target)
		if err!=nil || d.IsDir()!=fi.IsDir() || fi.Mode()&os.ModeSymlink!=0 {return errors.New("existing tor-bundle differs; choose a new output folder")}
		count++
		if d.IsDir(){return nil}
		if !fi.Mode().IsRegular(){return errors.New("existing tor-bundle contains an unexpected file")}
		a,err:=hashFile(p);if err!=nil{return err}
		b,err:=hashFile(target);if err!=nil{return err}
		if a!=b{return errors.New("existing tor-bundle differs; choose a new output folder")}
		return nil
	})
	if err!=nil{return err}
	return filepath.WalkDir(dest,func(_ string,_ fs.DirEntry,err error)error{
		if err!=nil{return err}
		count--
		if count<0{return errors.New("existing tor-bundle contains additional user files; choose a new output folder")}
		return nil
	})
}
func hashFile(p string)(string,error){
	f,err:=os.Open(p);if err!=nil{return "",err}
	defer f.Close()
	return digest(f)
}
