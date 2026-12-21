//go:build interop

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"time"

	"github.com/enfein/mieru/v3/apis/client"
	"github.com/enfein/mieru/v3/apis/common"
	pb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func mieruTest() {
	timer := time.AfterFunc(20*time.Second, func() { panic("Mieru timeout") })
	defer timer.Stop()
	endpoint, err := net.ResolveTCPAddr("tcp", os.Args[6])
	check(err)
	c := client.NewClient()
	profile := &pb.ClientProfile{
		ProfileName: proto.String("interop"),
		User:        &pb.User{Name: proto.String(os.Args[1]), Password: proto.String(os.Args[1])},
		Servers:     []*pb.ServerEndpoint{{IpAddress: proto.String("127.0.0.1"), PortBindings: []*pb.PortBinding{{Port: proto.Int32(int32(endpoint.Port)), Protocol: pb.TransportProtocol_TCP.Enum()}}}},
	}
	check(c.Store(&client.ClientConfig{Profile: profile}))
	check(c.Start())
	defer c.Stop()
	dest, err := net.ResolveTCPAddr("tcp", os.Args[3])
	check(err)
	udp, err := net.ResolveUDPAddr("udp", os.Args[7])
	check(err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 1; i <= 2; i++ {
		conn, err := c.DialContext(ctx, dest)
		check(err)
		defer conn.Close()
		check(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		b := bytes.Repeat([]byte("Mieru"), 8192*i)
		_, err = conn.Write(b)
		check(err)
		reply := make([]byte, len(b))
		_, err = io.ReadFull(conn, reply)
		check(err)
		if !bytes.Equal(reply, b) {
			panic("Mieru stream mismatch")
		}
	}
	conn, err := c.DialContext(ctx, udp)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(5 * time.Second)))
	packets := common.NewUDPAssociateWrapper(&common.PacketOverStreamTunnel{Conn: conn})
	_, err = packets.WriteTo([]byte("datagram"), udp)
	check(err)
	b := make([]byte, 256)
	n, _, err := packets.ReadFrom(b)
	check(err)
	if string(b[:n]) != "datagram" {
		panic("Mieru packet mismatch")
	}
}
