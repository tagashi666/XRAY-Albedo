// Independent TURN wire oracle: runs pinned Xray-core v26.12.22's own
// finalmask/turn client or a Pion TURN server behind a recording UDP proxy.
// The proxy normalizes STUN and ChannelData messages so the Go client and
// xray-rust's client can be compared message by message.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/pion/stun/v3"
	pionturn "github.com/pion/turn/v4"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xrayturn "github.com/xtls/xray-core/transport/internet/finalmask/turn"
)

type traceEvent struct {
	Dir     string   `json:"dir"`
	Kind    string   `json:"kind"`
	Method  string   `json:"method,omitempty"`
	Class   string   `json:"class,omitempty"`
	Attrs   []string `json:"attrs,omitempty"`
	Channel int      `json:"channel,omitempty"`
	Data    string   `json:"data,omitempty"`
}

func normalized(packet []byte, dir string) traceEvent {
	if len(packet) >= 4 && packet[0]&0xc0 == 0x40 {
		channel := int(binary.BigEndian.Uint16(packet[0:2]))
		length := int(binary.BigEndian.Uint16(packet[2:4]))
		if 4+length <= len(packet) {
			return traceEvent{
				Dir:     dir,
				Kind:    "channel",
				Channel: channel,
				Data:    hex.EncodeToString(packet[4 : 4+length]),
			}
		}
	}
	var message stun.Message
	message.Raw = append([]byte(nil), packet...)
	if err := message.Decode(); err != nil {
		return traceEvent{Dir: dir, Kind: "raw", Data: hex.EncodeToString(packet)}
	}
	attrs := make([]string, 0, len(message.Attributes))
	for _, attr := range message.Attributes {
		switch attr.Type {
		case stun.AttrXORPeerAddress, stun.AttrXORRelayedAddress, stun.AttrXORMappedAddress:
			var address stun.XORMappedAddress
			if err := address.GetFromAs(&message, attr.Type); err == nil && address.IP != nil {
				family := "ipv4"
				if address.IP.To4() == nil {
					family = "ipv6"
				}
				attrs = append(attrs, fmt.Sprintf("%s=%s", attr.Type.String(), family))
			} else {
				attrs = append(attrs, attr.Type.String()+"=invalid")
			}
		case stun.AttrMessageIntegrity:
			attrs = append(attrs, "MESSAGE-INTEGRITY")
		case stun.AttrFingerprint:
			attrs = append(attrs, "FINGERPRINT")
		case stun.AttrNonce:
			attrs = append(attrs, "NONCE")
		case stun.AttrUsername:
			attrs = append(attrs, "USERNAME="+string(attr.Value))
		case stun.AttrRealm:
			attrs = append(attrs, "REALM="+string(attr.Value))
		case stun.AttrData:
			attrs = append(attrs, "DATA="+hex.EncodeToString(attr.Value))
		case stun.AttrErrorCode:
			var code stun.ErrorCodeAttribute
			if err := code.GetFrom(&message); err == nil {
				attrs = append(attrs, fmt.Sprintf("ERROR-CODE=%d:%s", code.Code, code.Reason))
			} else {
				attrs = append(attrs, "ERROR-CODE")
			}
		case stun.AttrLifetime, stun.AttrRequestedTransport, stun.AttrChannelNumber:
			attrs = append(attrs, fmt.Sprintf("%s=%s", attr.Type.String(), hex.EncodeToString(attr.Value)))
		default:
			attrs = append(attrs, fmt.Sprintf("%s(%d)", attr.Type.String(), len(attr.Value)))
		}
	}
	sort.Strings(attrs)
	return traceEvent{
		Dir:    dir,
		Kind:   "stun",
		Method: message.Type.Method.String(),
		Class:  message.Type.Class.String(),
		Attrs:  attrs,
	}
}

type traceWriter struct {
	mu   sync.Mutex
	file *os.File
}

func (w *traceWriter) write(event traceEvent) error {
	encoded, err := json.Marshal(event)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.file.Write(append(encoded, '\n')); err != nil {
		return err
	}
	return nil
}

type ready struct {
	Proxy string `json:"proxy"`
	Echo  string `json:"echo"`
}

func runServer(tracePath string) error {
	turnConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	proxyConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		turnConn.Close()
		return err
	}
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		turnConn.Close()
		proxyConn.Close()
		return err
	}
	traceFile, err := os.Create(tracePath)
	if err != nil {
		turnConn.Close()
		proxyConn.Close()
		echoConn.Close()
		return err
	}
	writer := &traceWriter{file: traceFile}
	turnServer, err := pionturn.NewServer(pionturn.ServerConfig{
		Realm: "xray.test",
		AuthHandler: func(name, realm string, _ net.Addr) ([]byte, bool) {
			if name != "user" {
				return nil, false
			}
			return pionturn.GenerateAuthKey(name, realm, "pass"), true
		},
		PacketConnConfigs: []pionturn.PacketConnConfig{{
			PacketConn: turnConn,
			RelayAddressGenerator: &pionturn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
	})
	if err != nil {
		panic(err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], from)
		}
	}()

	serverAddr := turnConn.LocalAddr().(*net.UDPAddr)
	var proxyMu sync.Mutex
	var clientAddr *net.UDPAddr
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := proxyConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			fromServer := from.IP.Equal(serverAddr.IP) && from.Port == serverAddr.Port
			if fromServer {
				proxyMu.Lock()
				client := clientAddr
				proxyMu.Unlock()
				if client == nil {
					continue
				}
				_ = writer.write(normalized(buf[:n], "s2c"))
				_, _ = proxyConn.WriteToUDP(buf[:n], client)
				continue
			}
			proxyMu.Lock()
			copied := *from
			clientAddr = &copied
			proxyMu.Unlock()
			_ = writer.write(normalized(buf[:n], "c2s"))
			_, _ = proxyConn.WriteToUDP(buf[:n], serverAddr)
		}
	}()

	readyLine, err := json.Marshal(ready{
		Proxy: proxyConn.LocalAddr().String(),
		Echo:  echoConn.LocalAddr().String(),
	})
	if err != nil {
		return err
	}
	fmt.Println(string(readyLine))
	_ = os.Stdout.Sync()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	_ = turnServer.Close()
	_ = turnConn.Close()
	_ = proxyConn.Close()
	_ = echoConn.Close()
	_ = traceFile.Close()
	return nil
}

func runClient(proxyAddress, echoAddress string) error {
	echo, err := net.ResolveUDPAddr("udp4", echoAddress)
	if err != nil {
		return err
	}
	config := &xrayturn.Config{
		Servers: []*xrayturn.Server{{
			Server:   proxyAddress,
			Username: "user",
			Password: "pass",
		}},
		Timeout:            3000,
		Lifetime:           60,
		Idle:               60,
		DisableChannelBind: true,
	}
	dialer := &internet.MaskDialer{
		OwnerCtx: context.Background(),
		DialUDP: func(context.Context, xnet.Destination) (net.PacketConn, net.Addr, error) {
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			serverAddress, err := net.ResolveUDPAddr("udp4", proxyAddress)
			if err != nil {
				_ = socket.Close()
				return nil, nil, err
			}
			return socket, serverAddress, nil
		},
	}
	dest := xnet.UDPDestination(xnet.IPAddress(echo.IP), xnet.Port(echo.Port))
	conn, err := config.WrapPacketConnClient(context.Background(), nil, &dest, dialer)
	if err != nil {
		return err
	}
	defer conn.Close()
	for i := 0; i < 3; i++ {
		payload := []byte(fmt.Sprintf("turn-trace-%d", i))
		if _, err := conn.WriteTo(payload, nil); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 128)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != string(payload) {
			return errors.New("unexpected echo payload")
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: turn-trace server -trace file | client proxy echo")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		flags := flag.NewFlagSet("server", flag.ExitOnError)
		trace := flags.String("trace", "", "normalized trace JSONL path")
		_ = flags.Parse(os.Args[2:])
		if *trace == "" {
			fmt.Fprintln(os.Stderr, "-trace is required")
			os.Exit(2)
		}
		if err := runServer(*trace); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "client":
		if len(os.Args) != 4 {
			fmt.Fprintln(os.Stderr, "usage: turn-trace client proxy echo")
			os.Exit(2)
		}
		if err := runClient(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}
}
