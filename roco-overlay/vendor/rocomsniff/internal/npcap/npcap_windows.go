//go:build windows

package npcap

import (
	"fmt"
	"syscall"
	"unsafe"
)

// ---- libpcap(wpcap.dll)裸绑定 ----
//
// 只用到枚举/打开/读包/过滤/统计这几组 API,全部按 Windows x64 的 ABI 手工声明;
// 结构体都按 8 字节指针对齐布局,与 libpcap 的 C 结构一致。

var (
	dll           = syscall.NewLazyDLL("wpcap.dll")
	procFindDevs  = dll.NewProc("pcap_findalldevs")
	procFreeDevs  = dll.NewProc("pcap_freealldevs")
	procCreate    = dll.NewProc("pcap_create")
	procSetSnap   = dll.NewProc("pcap_set_snaplen")
	procSetPromis = dll.NewProc("pcap_set_promisc")
	procSetTimeo  = dll.NewProc("pcap_set_timeout")
	procSetImm    = dll.NewProc("pcap_set_immediate_mode")
	procActivate  = dll.NewProc("pcap_activate")
	procOpenLive  = dll.NewProc("pcap_open_live")
	procDataLink  = dll.NewProc("pcap_datalink")
	procCompile   = dll.NewProc("pcap_compile")
	procSetFilter = dll.NewProc("pcap_setfilter")
	procFreeCode  = dll.NewProc("pcap_freecode")
	procNextEx    = dll.NewProc("pcap_next_ex")
	procStats     = dll.NewProc("pcap_stats")
	procGetErr    = dll.NewProc("pcap_geterr")
	procClose     = dll.NewProc("pcap_close")
)

const (
	errBufSize = 256

	ifLoopback  = 0x00000001
	ifUp        = 0x00000002
	ifRunning   = 0x00000004
	ifWireless  = 0x00000008
	ifConnMask  = 0x00000030
	ifConnOK    = 0x00000010
	ifConnBad   = 0x00000020
	ifConnNA    = 0x00000030
	netmaskBits = 0 // 占位,避免误用
)

// pcapIf 对应 C 的 struct pcap_if。
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
	_           uint32 // C 侧尾部补齐到 8 字节
}

// pcapAddr 对应 C 的 struct pcap_addr。
type pcapAddr struct {
	Next      *pcapAddr
	Addr      uintptr
	Netmask   uintptr
	Broadaddr uintptr
	Dstaddr   uintptr
}

// pcapPkthdr 对应 Windows(libpcap)的 struct pcap_pkthdr:timeval 为两个 32 位 long。
type pcapPkthdr struct {
	tsSec  int32
	tsUsec int32
	caplen uint32
	len    uint32
}

// bpfProgram 对应 C 的 struct bpf_program。
type bpfProgram struct {
	len   uint32
	_     uint32
	insns uintptr
}

func cstr(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); i < 1<<16; i++ {
		c := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

func errbuf() []byte { return make([]byte, errBufSize) }

// Devices 枚举本机所有可抓包网卡。
func Devices() ([]Device, error) {
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("npcap: 加载 wpcap.dll 失败(是否已安装 Npcap?): %w", err)
	}
	var all *pcapIf
	buf := errbuf()
	r, _, _ := procFindDevs.Call(uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&buf[0])))
	if int32(r) != 0 {
		return nil, fmt.Errorf("npcap: pcap_findalldevs 失败: %s", cstr(&buf[0]))
	}
	defer procFreeDevs.Call(uintptr(unsafe.Pointer(all)))

	var out []Device
	for p := all; p != nil; p = p.Next {
		d := Device{Name: cstr(p.Name), Desc: cstr(p.Description)}
		d.Loopback = p.Flags&ifLoopback != 0
		d.Up = p.Flags&ifUp != 0
		d.Running = p.Flags&ifRunning != 0
		d.Wireless = p.Flags&ifWireless != 0
		switch p.Flags & ifConnMask {
		case ifConnOK:
			d.Connected = true
		case ifConnBad:
			d.Connected = false
		default:
			d.UnknownStatus = true
		}
		d.IPv4 = firstIPv4(p.Addresses)
		if d.Desc == "" {
			d.Desc = d.Name
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, ErrNoDevices
	}
	return out, nil
}

// firstIPv4 从 pcap_addr 链表里取第一个 IPv4 地址(AF_INET 的 sockaddr_in 第 4 字节起是 IP)。
func firstIPv4(a *pcapAddr) string {
	for ; a != nil; a = a.Next {
		if a.Addr == 0 {
			continue
		}
		family := cUint16(a.Addr)
		if family != 2 { // AF_INET
			continue
		}
		ip := cBytes(a.Addr+4, 4)
		if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 {
			continue
		}
		return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	}
	return ""
}

// openDevice 打开设备并装过滤器,返回原生句柄与 pcap_datalink。
// 优先用 pcap_create + 立即模式(低延迟),失败则退回 pcap_open_live。
func openDevice(device string, snaplen, timeoutMS int, bpf string) (uintptr, int, error) {
	if err := dll.Load(); err != nil {
		return 0, 0, fmt.Errorf("npcap: 加载 wpcap.dll 失败(是否已安装 Npcap?): %w", err)
	}
	name, err := syscall.BytePtrFromString(device)
	if err != nil {
		return 0, 0, err
	}
	buf := errbuf()
	var h uintptr
	if procCreate.Find() == nil {
		p, _, _ := procCreate.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])))
		if p == 0 {
			return 0, 0, fmt.Errorf("npcap: pcap_create 失败: %s", cstr(&buf[0]))
		}
		procSetSnap.Call(p, uintptr(snaplen))
		procSetPromis.Call(p, 0)
		procSetTimeo.Call(p, uintptr(timeoutMS))
		if procSetImm.Find() == nil {
			procSetImm.Call(p, 1)
		}
		r, _, _ := procActivate.Call(p)
		if int32(r) < 0 {
			msg := getErr(p)
			procClose.Call(p)
			return 0, 0, fmt.Errorf("npcap: 打开网卡失败(%s): %s", device, msg)
		}
		h = p
	} else {
		p, _, _ := procOpenLive.Call(
			uintptr(unsafe.Pointer(name)),
			uintptr(snaplen), 0, uintptr(timeoutMS),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		if p == 0 {
			return 0, 0, fmt.Errorf("npcap: pcap_open_live 失败(%s): %s", device, cstr(&buf[0]))
		}
		h = p
	}
	if bpf != "" {
		if err := setFilter(h, bpf); err != nil {
			procClose.Call(h)
			return 0, 0, err
		}
	}
	dlt, _, _ := procDataLink.Call(h)
	return h, int(int32(dlt)), nil
}

// setFilter 编译并安装 BPF 过滤器。
func setFilter(h uintptr, bpf string) error {
	expr, err := syscall.BytePtrFromString(bpf)
	if err != nil {
		return err
	}
	buf := errbuf()
	var prog bpfProgram
	r, _, _ := procCompile.Call(
		h,
		uintptr(unsafe.Pointer(&prog)),
		uintptr(unsafe.Pointer(expr)),
		1,          // optimize
		0xffffffff, // netmask: PCAP_NETMASK_UNKNOWN
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if int32(r) != 0 {
		return fmt.Errorf("npcap: 过滤表达式 %q 编译失败: %s", bpf, cstr(&buf[0]))
	}
	defer procFreeCode.Call(uintptr(unsafe.Pointer(&prog)))
	if r, _, _ = procSetFilter.Call(h, uintptr(unsafe.Pointer(&prog))); int32(r) != 0 {
		return fmt.Errorf("npcap: 安装过滤器失败: %s", getErr(h))
	}
	return nil
}

// nextEx 读一个包;返回 (nil,nil,nil) 表示超时。
func nextEx(h uintptr) (*pcapPkthdr, []byte, error) {
	var hdr *pcapPkthdr
	var data *byte
	r, _, _ := procNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
	switch int32(r) {
	case 1:
		if hdr == nil || data == nil {
			return nil, nil, nil
		}
		if hdr.caplen == 0 || hdr.caplen > 1<<24 {
			return nil, nil, nil
		}
		return hdr, unsafe.Slice(data, int(hdr.caplen)), nil
	case 0:
		return nil, nil, nil
	case -2:
		return nil, nil, errClosed
	default:
		return nil, nil, fmt.Errorf("npcap: 读包失败: %s", getErr(h))
	}
}

func pcapStats(h uintptr) (recv, drop uint32, err error) {
	// struct pcap_stat { u_int ps_recv; u_int ps_drop; u_int ps_ifdrop; }
	var st [3]uint32
	r, _, _ := procStats.Call(h, uintptr(unsafe.Pointer(&st[0])))
	if int32(r) != 0 {
		return 0, 0, fmt.Errorf("npcap: pcap_stats 失败: %s", getErr(h))
	}
	return st[0], st[1], nil
}

func getErr(h uintptr) string {
	p, _, _ := procGetErr.Call(h)
	if p == 0 {
		return "unknown error"
	}
	return cstrP(p)
}

func closeHandle(h uintptr) {
	if h != 0 {
		procClose.Call(h)
	}
}

// ---- C 指针辅助 ——
//
// 这些指针是 libpcap/C 侧的内存(不是 Go 堆对象),只能以 uintptr 形式拿到,故这里做
// uintptr → 指针的转换。go:nocheckptr 告诉编译器:这是有意为之,指针检查不适用。
// (go vet 的 unsafeptr 检查仍会对这三行报 "possible misuse of unsafe.Pointer" —— 这是
//  uintptr ↔ 指针互转的固有误报:C 侧内存不是 Go 堆对象,无法给出 unsafe.Pointer 形式的来源。)

//go:nocheckptr
func cUint16(p uintptr) uint16 { return *(*uint16)(unsafe.Pointer(p)) }

//go:nocheckptr
func cBytes(p uintptr, n int) []byte { return unsafe.Slice((*byte)(unsafe.Pointer(p)), n) }

//go:nocheckptr
func cstrP(p uintptr) string { return cstr((*byte)(unsafe.Pointer(p))) }
