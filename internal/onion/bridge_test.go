package onion

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func exampleService() string { return exampleServiceByte(0) }

func exampleServiceByte(first byte) string {
	pub := make([]byte,32)
	pub[0] = first
	h := sha3.New256()
	h.Write([]byte(".onion checksum")); h.Write(pub); h.Write([]byte{3})
	addr := append(append(pub,h.Sum(nil)[:2]...),3)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addr))+".onion"
}

func TestServiceNamesAndLoopbackScope(t *testing.T) {
	good := exampleService()
	if !ValidHost(good) { t.Fatal("valid v3 name rejected") }
	for _, bad := range []string{"127.0.0.1","service.example", "z"+good[1:], strings.ToUpper(good),good+"/",strings.Repeat("a",56)+".onion"} {
		if ValidHost(bad) { t.Fatalf("accepted %q",bad) }
	}
	for _, bad := range []string{"localhost:9050","0.0.0.0:9050","127.0.0.1:0","192.0.2.1:9050","[::]:9050"} {
		if loopbackEndpoint(bad) { t.Fatalf("accepted %q",bad) }
	}
}

func TestControlReadsOnlyLocalSOCKS(t *testing.T) {
	l, err := net.Listen("tcp4","127.0.0.1:0"); if err != nil { t.Fatal(err) }
	defer l.Close()
	cookie := bytes.Repeat([]byte{31},32)
	done := make(chan error,1)
	go func(){
		c, err := l.Accept()
		if err != nil { done<-err; return }; defer c.Close()
		r := bufio.NewReader(c)
		auth, err := r.ReadString('\n')
		if err != nil || auth != "AUTHENTICATE "+hex.EncodeToString(cookie)+"\r\n" { done<-fmt.Errorf("invalid authentication"); return }
		fmt.Fprint(c,"250 OK\r\n")
		query, err := r.ReadString('\n')
		if err != nil || query != "GETINFO net/listeners/socks\r\n" { done<-fmt.Errorf("unexpected request"); return }
		_, err = fmt.Fprint(c,"250-net/listeners/socks=\"127.0.0.1:31000\"\r\n250 OK\r\n")
		done<-err
	}()
	ctx,cancel := context.WithTimeout(context.Background(),time.Second*3); defer cancel()
	port, err := listeners(ctx,l.Addr().String(),cookie)
	if err != nil || port != "127.0.0.1:31000" { t.Fatalf("port %q: %v",port,err) }
	if err = <-done; err != nil { t.Fatal(err) }
}

// A local fake Tor SOCKS server verifies that the bridge sends a name (ATYP 3),
// with no DNS resolution and no arbitrary destination supplied by the user.
func TestBridgeCarriesBytesToPinnedOnionOverSOCKS(t *testing.T) {
	host := exampleService()
	socks, err := net.Listen("tcp4","127.0.0.1:0"); if err != nil { t.Fatal(err) }; defer socks.Close()
	entry, err := net.Listen("tcp4","127.0.0.1:0"); if err != nil { t.Fatal(err) }
	ctx,cancel := context.WithTimeout(context.Background(),5*time.Second); defer cancel()
	dialer, err := onionDialer(socks.Addr().String()); if err != nil { t.Fatal(err) }
	go serveBridge(ctx,entry,dialer,host)
	done := make(chan error,1)
	go func(){
		c, err := socks.Accept()
		if err != nil { done<-err; return }; defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4*time.Second))
		buf := make([]byte,3)
		if _,err = io.ReadFull(c,buf); err != nil || !bytes.Equal(buf,[]byte{5,1,0}) { done<-fmt.Errorf("SOCKS5 greeting"); return }
		if _,err=c.Write([]byte{5,0}); err != nil { done<-err; return }
		buf=make([]byte,5)
		if _,err = io.ReadFull(c,buf); err != nil || !bytes.Equal(buf[:4],[]byte{5,1,0,3}) { done<-fmt.Errorf("SOCKS5 CONNECT"); return }
		target:=make([]byte,int(buf[4])+2)
		if _,err=io.ReadFull(c,target); err != nil || string(target[:len(target)-2])!=host || binary.BigEndian.Uint16(target[len(target)-2:])!=31080 { done<-fmt.Errorf("SOCKS5 target"); return }
		if _,err=c.Write([]byte{5,0,0,1,127,0,0,1,0,0}); err != nil { done<-err; return }
		payload:=make([]byte,4); if _,err=io.ReadFull(c,payload); err==nil { _,err=c.Write(payload) }; done<-err
	}()
	client,err := net.DialTimeout("tcp4",entry.Addr().String(),time.Second); if err != nil { t.Fatal(err) }; defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4*time.Second))
	if _,err=client.Write([]byte("test")); err != nil { t.Fatal(err) }
	got:=make([]byte,4); if _,err=io.ReadFull(client,got); err != nil || string(got)!="test" { t.Fatalf("echo %q: %v",got,err) }
	if err=<-done;err!=nil {t.Fatal(err)}
}

type testRelayDialer struct {
	primary string
	backup string
}

func (d testRelayDialer) DialContext(ctx context.Context, network, addr string) (net.Conn,error) {
	if network != "tcp" || addr != net.JoinHostPort(d.backup,ServicePort) {
		return nil, fmt.Errorf("unavailable relay %s",addr)
	}
	a,b:=net.Pipe()
	go func(){
		defer b.Close()
		var p [4]byte
		if _,err:=io.ReadFull(b,p[:]); err==nil { _,_=b.Write(p[:]) }
	}()
	return a,nil
}

// Each bridge has its own accept loop and failure budget. With the primary
// endpoint down, traffic to the locally pinned backup still has a usable path.
func TestOfflinePrimaryDoesNotBlockBackup(t *testing.T) {
	primary:=exampleServiceByte(1)
	backup:=exampleServiceByte(2)
	d:=testRelayDialer{primary,backup}
	ctx,cancel:=context.WithCancel(context.Background()); defer cancel()
	addresses:=make([]string,0,2)
	for _,host:=range []string{primary,backup}{
		l,e:=net.Listen("tcp4","127.0.0.1:0"); if e!=nil { t.Fatal(e) }
		addresses=append(addresses,l.Addr().String())
		go serveBridge(ctx,l,d,host)
	}
	for i,addr:=range addresses {
		c,e:=net.DialTimeout("tcp4",addr,time.Second)
		if e!=nil { t.Fatal(e) }
		_ = c.SetDeadline(time.Now().Add(2*time.Second))
		_,_ = c.Write([]byte("IBR6"))
		buf:=make([]byte,4)
		_,e=io.ReadFull(c,buf)
		c.Close()
		if i==0 && e==nil { t.Fatal("failed primary forwarded data") }
		if i==1 && (e!=nil || string(buf)!="IBR6") { t.Fatalf("backup failed %q: %v",buf,e) }
	}
}
