// A standalone Pion TURN server for the xray-rust TURN client's live tests.
// It listens on a loopback UDP port and prints the normalized `host:port`
// address once ready. Credentials default to user/pass and can be overridden
// with -user and -pass.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/pion/turn/v4"
)

func main() {
	user := flag.String("user", "user", "TURN username")
	pass := flag.String("pass", "pass", "TURN password")
	flag.Parse()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "xray.test",
		AuthHandler: func(name, realm string, _ net.Addr) ([]byte, bool) {
			if name != *user {
				return nil, false
			}
			return turn.GenerateAuthKey(name, realm, *pass), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: conn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(conn.LocalAddr().String())
	os.Stdout.Sync()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	_ = server.Close()
	_ = conn.Close()
}
