// Package pump 负责把抓包源接进解析引擎:实时网卡走 Npcap,离线走 pcap/pcapng 文件回放。
// 两条路径最终都交给 rocom-parse 的 capture.Engine(magic 同步 → TCP 重组 → GCP 分帧 →
// 0x1002 ACK 取密钥 → 0x4013 AES-CBC 解密 → 应用层 opcode)。
package pump

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/whoisnian/rocom-parse/capture"

	"rocomsniff/internal/npcap"
	"rocomsniff/internal/sniff"
)

// DefaultBPF 返回默认的抓包过滤表达式。
func DefaultBPF(port int) string {
	return fmt.Sprintf("tcp port %d", port)
}

// Live 在一块网卡上启动实时抓包。返回的 stop 函数用于停止(关闭句柄会让读包循环退出)。
func Live(c *sniff.Collector, dev npcap.Device, port int, bpf string, snaplen, timeoutMS int) (func() error, error) {
	h, err := npcap.NewHandle(dev.Name, snaplen, timeoutMS, bpf)
	if err != nil {
		return nil, err
	}
	name := dev.Desc
	if dev.IPv4 != "" {
		name = fmt.Sprintf("%s [%s]", dev.Desc, dev.IPv4)
	}
	src := sniff.NewSource(name, "live", dev.Name, npcap.LinkName(h.LinkType())).SetInner(h)
	c.AddSource(src)

	eng := capture.NewEngine(port)
	eng.Keys = c
	c.AddEngine(eng)

	ps := gopacket.NewPacketSource(src, h.LinkType())
	log.Printf("开始抓包: %s,过滤 %q", h.String(), bpf)
	go func() {
		eng.Process(ps)
		src.SetErr("读包循环已结束")
	}()
	return h.Close, nil
}

// File 按顺序回放多份 pcap/pcapng,把它们当成一条连续的流(会话密钥只在第一份的 0x1002
// ACK 里,轮转抓包必须这样读)。
func File(c *sniff.Collector, paths []string, port int) error {
	mf, err := newMultiFile(paths)
	if err != nil {
		return err
	}
	src := sniff.NewSource(strings.Join(paths, ", "), "pcap", strings.Join(paths, ", "), npcap.LinkName(mf.LinkType())).SetInner(mf)
	c.AddSource(src)

	eng := capture.NewEngine(port)
	eng.Keys = c
	c.AddEngine(eng)

	ps := gopacket.NewPacketSource(src, mf.LinkType())
	eng.Process(ps)
	return nil
}

// multiFile 把多份抓包文件串成一个 gopacket.PacketDataSource,跨文件保持连续。
type multiFile struct {
	paths []string
	idx   int
	cur   gopacket.PacketDataSource
	file  *os.File
	link  layers.LinkType
	n     int64
}

// newMultiFile 打开第一份文件并确定链路层类型。
func newMultiFile(paths []string) (*multiFile, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("没有给出 pcap 文件")
	}
	m := &multiFile{paths: paths}
	if err := m.open(0); err != nil {
		return nil, err
	}
	return m, nil
}

// open 打开第 i 份文件。
func (m *multiFile) open(i int) error {
	f, err := os.Open(m.paths[i])
	if err != nil {
		return err
	}
	var r gopacket.PacketDataSource
	var link layers.LinkType
	magic := make([]byte, 4)
	if n, _ := io.ReadFull(f, magic); n == 4 {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return err
		}
		switch {
		case magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a:
			ng, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
			if err != nil {
				f.Close()
				return fmt.Errorf("%s: %w", m.paths[i], err)
			}
			r, link = ng, ng.LinkType()
		default:
			rd, err := pcapgo.NewReader(f)
			if err != nil {
				f.Close()
				return fmt.Errorf("%s: %w(只支持 pcap/pcapng)", m.paths[i], err)
			}
			r, link = rd, rd.LinkType()
		}
	} else {
		f.Close()
		return fmt.Errorf("%s: 空文件或读不到文件头", m.paths[i])
	}
	m.file = f
	m.cur = r
	m.idx = i
	if i == 0 {
		m.link = link
	}
	log.Printf("回放 %s (datalink=%s)", m.paths[i], npcap.LinkName(link))
	return nil
}

// LinkType 返回第一份文件的链路层类型。
func (m *multiFile) LinkType() layers.LinkType { return m.link }

// ReadPacketData 读一个包,当前文件读完则切到下一份;全部读完返回 io.EOF。
func (m *multiFile) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	for {
		data, ci, err := m.cur.ReadPacketData()
		if err == nil {
			m.n++
			return data, ci, nil
		}
		if err != io.EOF {
			return nil, ci, err
		}
		// 当前文件读完:切下一份,全部读完才算真 EOF。
		if m.file != nil {
			m.file.Close()
			m.file = nil
		}
		if m.idx+1 >= len(m.paths) {
			return nil, ci, io.EOF
		}
		if err := m.open(m.idx + 1); err != nil {
			return nil, ci, err
		}
	}
}
