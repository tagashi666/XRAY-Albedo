// Records Xray-core v26.12.22's turn.ParseServer normalizations and
// conf.Turn.Build verdicts as JSON vectors for xray-rust's parser tests.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask/turn"
)

type parseCase struct {
	Input      string `json:"input"`
	Normalized string `json:"normalized,omitempty"`
	Error      string `json:"error,omitempty"`
}

type serverView struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type buildView struct {
	Servers            []serverView `json:"servers"`
	Timeout            int64        `json:"timeout"`
	Lifetime           int64        `json:"lifetime"`
	Idle               int64        `json:"idle"`
	DisableChannelBind bool         `json:"disableChannelBind"`
}

type buildCase struct {
	Settings   json.RawMessage `json:"settings"`
	Error      string          `json:"error,omitempty"`
	Normalized *buildView      `json:"normalized,omitempty"`
}

type result struct {
	ParseServer []parseCase `json:"parseServer"`
	Build       []buildCase `json:"build"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: turn-oracle out.json")
		os.Exit(2)
	}
	inputs := []string{
		"turn.example.com",
		"turn.example.com:3479",
		"turn:turn.example.com:3478",
		"turn://turn.example.com",
		"turn:192.0.2.1:3478?transport=udp",
		"turn:192.0.2.1:3478?transport=UDP",
		"[::1]:3478",
		"2001:db8::1",
		" turn.example.com:3478 ",
		"turn.example.com:3478?foo=bar&transport=udp",
		"",
		"turn:",
		"turns:example.com:5349",
		"stun:example.com:3478",
		"stuns:example.com:3478",
		"turn:example.com:3478?transport=tcp",
		"turn:example.com:3478?transport",
		"http://example.com:3478",
		"turn:user:pass@example.com:3478",
		"turn:example.com/path",
		"example.com:0",
		"example.com:70000",
		"example.com:abc",
		"[::1]",
		"2001:db8::1:3478",
	}
	parseCases := make([]parseCase, 0, len(inputs))
	for _, input := range inputs {
		normalized, err := turn.ParseServer(input)
		if err != nil {
			parseCases = append(parseCases, parseCase{Input: input, Error: err.Error()})
		} else {
			parseCases = append(parseCases, parseCase{Input: input, Normalized: normalized})
		}
	}
	rawSettings := []string{
		`{"servers":[{"server":"turn.example.com","username":"u","password":"p"}]}`,
		`{"servers":[{"server":"turn:192.0.2.1:3478?transport=udp","username":"u","password":"p"}],"timeout":1500,"lifetime":120,"idle":30,"noChannelBind":true}`,
		`{"servers":[{"server":"turn.example.com","username":"u","password":"p"},{"server":"[::1]:3478","username":"u2","password":"p2"}],"timeout":-5,"lifetime":0,"idle":0}`,
		`{"servers":[{"server":"turn.example.com","username":"u","password":""}]}`,
		`{"servers":[{"server":"turn.example.com","username":"","password":"p"}]}`,
		`{"servers":[null]}`,
		`{"servers":["turn.example.com"]}`,
		`{"servers":[]}`,
		`{}`,
		`null`,
		`{"servers":[{"server":"turns:turn.example.com","username":"u","password":"p"}]}`,
		`{"servers":[{"server":"turn.example.com","username":"u","password":"p"}],"timeout":"5"}`,
		`{"servers":[{"server":"turn.example.com","username":"u","password":"p"}],"timeout":1.5}`,
		`{"servers":[{"server":"turn.example.com","username":"u","password":"p"}],"noChannelBind":"yes"}`,
		`{"servers":{}}`,
	}
	buildCases := make([]buildCase, 0, len(rawSettings))
	for _, raw := range rawSettings {
		var config conf.Turn
		if err := json.Unmarshal([]byte(raw), &config); err != nil {
			buildCases = append(buildCases, buildCase{Settings: json.RawMessage(raw), Error: err.Error()})
			continue
		}
		built, err := config.Build()
		if err != nil {
			buildCases = append(buildCases, buildCase{Settings: json.RawMessage(raw), Error: err.Error()})
			continue
		}
		cfg := built.(*turn.Config)
		view := &buildView{
			Timeout:            cfg.Timeout,
			Lifetime:           cfg.Lifetime,
			Idle:               cfg.Idle,
			DisableChannelBind: cfg.DisableChannelBind,
			Servers:            make([]serverView, 0, len(cfg.Servers)),
		}
		for _, server := range cfg.Servers {
			view.Servers = append(view.Servers, serverView{
				Server:   server.Server,
				Username: server.Username,
				Password: server.Password,
			})
		}
		buildCases = append(buildCases, buildCase{Settings: json.RawMessage(raw), Normalized: view})
	}
	encoded, err := json.MarshalIndent(result{ParseServer: parseCases, Build: buildCases}, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[1], append(encoded, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
