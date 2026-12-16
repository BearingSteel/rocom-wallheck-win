//go:build !windows

package npcap

import (
	"errors"
)

// 非 Windows 平台只保留编译占位:本项目面向 Windows 的 Npcap,其它平台请用 -pcap 回放 pcap 文件。

var errNotWindows = errors.New("npcap: 仅 Windows 支持实时抓包(其它平台请用 -pcap 回放 pcap 文件)")

// Devices 非 Windows 平台恒返回错误。
func Devices() ([]Device, error) { return nil, errNotWindows }

type pcapPkthdr struct {
	tsSec  int32
	tsUsec int32
	caplen uint32
	len    uint32
}

func openDevice(device string, snaplen, timeoutMS int, bpf string) (uintptr, int, error) {
	return 0, 0, errNotWindows
}

func nextEx(h uintptr) (*pcapPkthdr, []byte, error) { return nil, nil, errNotWindows }

func pcapStats(h uintptr) (recv, drop uint32, err error) { return 0, 0, errNotWindows }

func getErr(h uintptr) string { return errNotWindows.Error() }

func closeHandle(h uintptr) {}
