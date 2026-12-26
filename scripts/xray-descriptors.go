//go:build ignore

// Run from the pinned Xray-core checkout. Writes a stable FileDescriptorSet
// for the same package graph as the upstream CLI. Xray-core is MPL-2.0.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"

	_ "github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/commands/all"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

func main() {
	head, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != "cb0b20ee851d7fd68a903756b0c6ae3cd6486349" {
		panic("run inside Xray-core v26.12.22")
	}
	set := &descriptorpb.FileDescriptorSet{}
	protoregistry.GlobalFiles.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		set.File = append(set.File, protodesc.ToFileDescriptorProto(f))
		return true
	})
	sort.Slice(set.File, func(i, j int) bool { return set.File[i].GetName() < set.File[j].GetName() })
	data, err := (proto.MarshalOptions{Deterministic: true}).Marshal(set)
	if err != nil {
		panic(err)
	}
	if err = os.WriteFile(os.Args[1], data, 0644); err != nil {
		panic(err)
	}
	fmt.Println(len(set.File), "files", len(data), "bytes")
}
