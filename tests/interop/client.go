//go:build interop

// This client is used by integration tests only. The node binary is pure Rust.
package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	mieruTest()
	realityTest()
	for _, security := range []string{"aes-128-gcm", "chacha20-poly1305"} {
		client, err := vmess.NewClient(os.Args[1], security, 0, vmess.ClientWithGlobalPadding())
		check(err)
		raw, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
		check(err)
		check(raw.SetDeadline(time.Now().Add(5 * time.Second)))
		conn, err := client.DialConn(raw, M.ParseSocksaddr(os.Args[3]))
		check(err)
		for _, data := range [][]byte{[]byte("hello"), bytes.Repeat([]byte("test-"), 4096)} {
			_, err = conn.Write(data)
			check(err)
			reply := make([]byte, len(data))
			_, err = io.ReadFull(conn, reply)
			check(err)
			if !bytes.Equal(data, reply) {
				panic("content mismatch")
			}
		}
		conn.Close()
	}
}
