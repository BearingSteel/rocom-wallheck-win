// Package npcap 是「纯 Go、无 cgo」的 Npcap 抓包源:通过 syscall 直接调用 Npcap 自带的
// wpcap.dll(标准 libpcap API),枚举网卡、装 BPF 过滤器、读取原始链路层帧,再交给 gopacket
// 解析。相比 gopacket/pcap(需 cgo + C 编译器)的好处:`go build` 一条命令就能出 Windows 二进制;
// 并且在 Npcap 安装时没有勾选「仅允许管理员访问」的情况下,只读抓包不需要管理员权限。
//
// 只依赖 Npcap 运行时(wpcap.dll + 已运行的 npcap 服务),Windows 上装过 Wireshark 一般就有。
package npcap

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Device 是一块可抓包的网卡。
type Device struct {
	Name      string `json:"name"` // 传给 pcap 的设备名,如 \Device\NPF_{GUID}
	Desc      string `json:"desc"` // 友好描述,如 "Intel(R) Wi-Fi 6 AX200 160MHz"
	IPv4      string `json:"ipv4"` // 首个 IPv4 地址(可能为空)
	Loopback  bool   `json:"loopback"`
	Up        bool   `json:"up"`
	Running   bool   `json:"running"`
	Wireless  bool   `json:"wireless"`
	Connected bool   `json:"connected"`
	// UnknownStatus 表示 libpcap 没给出连接状态(此时 Connected 无意义)。
	UnknownStatus bool `json:"unknownStatus"`
}

// IsVirtual 判断这块网卡是否大概率与游戏流量无关(虚拟/过滤器类网卡)。
func (d Device) IsVirtual() bool {
	for _, s := range []string{"WAN Miniport", "Wi-Fi Direct", "TAP-Windows", "Virtual", "Hyper-V", "VMware", "VirtualBox", "Loopback", "Bluetooth", "Npcap"} {
		if containsFold(d.Desc, s) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if 'A' <= a && a <= 'Z' {
				a += 'a' - 'A'
			}
			if 'A' <= b && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// ErrNoDevices 表示没枚举到任何网卡(通常说明 Npcap 没装或 npcap 服务没起)。
var ErrNoDevices = errors.New("npcap: 没有可用网卡(是否已安装 Npcap 并启动 npcap 服务?)")

// errClosed 在句柄关闭后由 ReadPacketData 返回,gopacket 会把它当成流结束。
var errClosed = io.EOF

// Handle 是一个打开着的抓包句柄。只能由一个协程读取;Close 可与 ReadPacketData 并发调用。
type Handle struct {
	ptr      uintptr
	dev      string
	linkType layers.LinkType
	snaplen  int
	closed   bool
	lock     chan struct{} // 容量 1 的令牌锁:串行化 pcap_next_ex 与 pcap_close
}

// NewHandle 打开 device,装配 BPF 过滤器 bpf(bpf 为空则不过滤)。
// timeoutMS 为读超时(毫秒),仅在不支持立即模式时起作用。
func NewHandle(device string, snaplen, timeoutMS int, bpf string) (*Handle, error) {
	if snaplen <= 0 {
		snaplen = 262144
	}
	if timeoutMS <= 0 {
		timeoutMS = 100
	}
	ptr, dlt, err := openDevice(device, snaplen, timeoutMS, bpf)
	if err != nil {
		return nil, err
	}
	h := &Handle{
		ptr:      ptr,
		dev:      device,
		linkType: linkTypeOf(dlt),
		snaplen:  snaplen,
		lock:     make(chan struct{}, 1),
	}
	h.lock <- struct{}{}
	return h, nil
}

// LinkType 返回链路层类型,供 gopacket 解码。
func (h *Handle) LinkType() layers.LinkType { return h.linkType }

// Device 返回设备名。
func (h *Handle) Device() string { return h.dev }

// String 便于日志输出。
func (h *Handle) String() string {
	return fmt.Sprintf("%s (datalink=%d, snaplen=%d)", h.dev, int(h.linkType), h.snaplen)
}

// ReadPacketData 读一个原始帧,语义同 gopacket.PacketDataSource:超时返回 (nil,ci,nil)。
func (h *Handle) ReadPacketData() (data []byte, ci gopacket.CaptureInfo, err error) {
	<-h.lock
	defer func() { h.lock <- struct{}{} }()
	if h.closed {
		return nil, ci, errClosed
	}
	hdr, buf, err := nextEx(h.ptr)
	if err != nil {
		return nil, ci, err
	}
	if hdr == nil || len(buf) == 0 {
		return nil, ci, nil // 超时,暂无包
	}
	ci.Timestamp = time.Unix(int64(hdr.tsSec), int64(hdr.tsUsec)*1000)
	ci.CaptureLength = len(buf)
	ci.Length = int(hdr.len)
	return buf, ci, nil
}

// Stats 返回 (已收到, 已丢弃) 的包数。
func (h *Handle) Stats() (recv, drop uint32, err error) {
	<-h.lock
	defer func() { h.lock <- struct{}{} }()
	if h.closed {
		return 0, 0, errClosed
	}
	return pcapStats(h.ptr)
}

// Close 关闭句柄,可重复调用。
func (h *Handle) Close() error {
	<-h.lock
	if h.closed {
		h.lock <- struct{}{}
		return nil
	}
	ptr := h.ptr
	h.closed = true
	h.lock <- struct{}{}
	closeHandle(ptr)
	return nil
}

// linkTypeOf 把 pcap_datalink 的返回值映射成 gopacket 链路层类型。
func linkTypeOf(dlt int) layers.LinkType {
	switch dlt {
	case 0: // DLT_NULL:4 字节地址族前缀 + IP
		return layers.LinkTypeNull
	case 1: // DLT_EN10MB
		return layers.LinkTypeEthernet
	case 12, 101: // DLT_RAW
		return layers.LinkTypeRaw
	case 228: // DLT_IPV4
		return layers.LinkTypeIPv4
	case 229: // DLT_IPV6
		return layers.LinkTypeIPv6
	case 113: // DLT_LINUX_SLL
		return layers.LinkTypeLinuxSLL
	default:
		return layers.LinkTypeEthernet
	}
}

// LinkName 返回链路层类型的中文/英文说明(日志与界面展示用)。
func LinkName(lt layers.LinkType) string {
	switch lt {
	case layers.LinkTypeNull:
		return "Null(回环)"
	case layers.LinkTypeEthernet:
		return "Ethernet"
	case layers.LinkTypeRaw:
		return "Raw IP"
	case layers.LinkTypeIPv4:
		return "IPv4"
	case layers.LinkTypeIPv6:
		return "IPv6"
	case layers.LinkTypeLinuxSLL:
		return "Linux SLL"
	default:
		return fmt.Sprintf("DLT(%d)", int(lt))
	}
}
