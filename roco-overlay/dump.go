package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"rocomsniff/internal/sniff"
)

// captureDumper 是调试版的一次启动抓包记录。
//
//   - .txt:可读索引 + 战斗/场景等关键字段摘要;
//   - .bin:每条消息的完整「解密后应用体」原始字节,1x 存储。
//
// protobuf 直接转 hex/base64 文本会膨胀数倍,所以完整数据只放 bin;
// txt 只放人看得懂的摘要和 bin 偏移。正式版不会创建这些文件。
type captureDumper struct {
	mu   sync.Mutex
	f    *os.File // txt 索引
	bin  *os.File // 原始解密数据
	path string
	// binPath 是同名 .bin 的路径;binOffset 是下一条记录的起始偏移。
	binPath   string
	binOffset int64
	// uid 返回本机账号 uid(由 main 在 collector 建好后注入),用于区分 0x1324 里
	// 「自己换人」和「对面换人」。
	uid  func() uint32
	msgs int // 实际写进去的消息数
	all  int // 本次启动收到的消息总数
}

const (
	// dumpTimeLayout 故意用全角冒号:Windows 文件名不允许半角冒号,
	// 全角看起来和用户要求的 2026-11-01-11:11:12 一致。
	dumpTimeLayout = "2006-01-02-15：04：05"

	// binMagic 是 .bin 的文件头;后面是连续记录:
	//   id u64 | timeUnixMilli u64 | opcode u16 | dir u8 | appLen u32 | app bytes
	// dir: 0=c2s, 1=s2c, 2=其他。所有整数都是大端。
	binMagic = "RWDB1\n"
)

// dumpFileName 生成「RocoWallhack抓包信息-2026-11-01-11：11：12」。
func dumpFileName(at time.Time) string {
	return "RocoWallhack抓包信息-" + at.Format(dumpTimeLayout)
}

// exeDir 返回 exe 所在目录;取不到时退回当前工作目录。
func exeDir() string {
	if p, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		return filepath.Dir(p)
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

// startDebugDump 只在调试版启动抓包落盘;正式版返回 nil。
func startDebugDump() *captureDumper {
	if !isDebugBuild() {
		return nil
	}
	dir := exeDir()
	base := filepath.Join(dir, dumpFileName(time.Now()))
	txtPath := base + ".txt"
	binPath := base + ".bin"
	f, err := os.Create(txtPath)
	if err != nil {
		log.Printf("抓包索引文件创建失败(%s): %v", txtPath, err)
		return nil
	}
	bin, err := os.Create(binPath)
	if err != nil {
		_ = f.Close()
		log.Printf("抓包数据文件创建失败(%s): %v", binPath, err)
		return nil
	}
	d := &captureDumper{f: f, bin: bin, path: txtPath, binPath: binPath}
	d.writeHeader()
	d.writeBinHeader()
	log.Printf("抓包数据将写入: %s + %s", txtPath, binPath)
	return d
}

func (d *captureDumper) writeHeader() {
	d.mu.Lock()
	defer d.mu.Unlock()
	host, _ := os.Hostname()
	fmt.Fprintf(d.f, "RocoWallhack 抓包信息\n")
	fmt.Fprintf(d.f, "版本: %s\n", version)
	fmt.Fprintf(d.f, "启动时间: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(d.f, "主机: %s\n", host)
	fmt.Fprintf(d.f, "程序: %s\n", os.Args[0])
	fmt.Fprintf(d.f, "原始解密数据: %s\n", filepath.Base(d.binPath))
	fmt.Fprintf(d.f, "\n说明: 本文件是可读索引;每条消息的完整「解密后应用体」在同名 .bin 文件里。\n")
	fmt.Fprintf(d.f, "二进制按 1x 保存,不会像 hex/bit 文本那样膨胀 8~9 倍;txt 只留摘要和 bin 偏移。\n")
	fmt.Fprintf(d.f, ".bin 记录格式: id u64 | timeMs u64 | opcode u16 | dir u8 | len u32 | payload(大端)。\n")
	fmt.Fprintf(d.f, "时间后的 #N 是消息序号,按抓到的先后递增。\n")
	fmt.Fprintf(d.f, "%s\n\n", strings.Repeat("=", 72))
}

func (d *captureDumper) writeBinHeader() {
	if d.bin == nil {
		return
	}
	n, _ := d.bin.WriteString(binMagic)
	d.binOffset = int64(n)
}

// OnMsg 实现 sniff.Config.OnMsg:每条非空消息都写一条 bin 原始记录,
// txt 里再写可读摘要和该记录在 bin 里的偏移。
func (d *captureDumper) OnMsg(m *sniff.Msg) {
	if d == nil || m == nil {
		return
	}
	app := m.App()
	var owner uint32
	if d.uid != nil {
		owner = d.uid()
	}
	summary := m.DebugSummary(owner, nameByConf)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f == nil {
		return
	}
	d.all++
	if len(app) == 0 {
		return
	}
	d.msgs++

	// 写 bin:记录头 + 原始解密应用体
	offset := d.binOffset
	if d.bin != nil {
		var hdr [23]byte
		binary.BigEndian.PutUint64(hdr[0:8], m.ID)
		binary.BigEndian.PutUint64(hdr[8:16], uint64(m.Time.UnixMilli()))
		binary.BigEndian.PutUint16(hdr[16:18], m.Opcode)
		hdr[18] = dumpDirByte(m.Dir)
		binary.BigEndian.PutUint32(hdr[19:23], uint32(len(app)))
		_, _ = d.bin.Write(hdr[:])
		_, _ = d.bin.Write(app)
		d.binOffset += int64(len(hdr) + len(app))
	}

	// 写 txt 索引/摘要
	fmt.Fprintf(d.f, "===== #%d %s %s 0x%04x %s =====\n",
		m.ID, m.Time.Format("2006-01-02 15:04:05.000"), m.Dir, m.Opcode, m.Name)
	fmt.Fprintf(d.f, "应用体: %d 字节 @ bin 偏移 %d\n", len(app), offset)
	fmt.Fprintf(d.f, "会话: %s -> %s\n", m.Client, m.Server)
	if summary != "" {
		fmt.Fprintf(d.f, "%s", summary)
	}
	fmt.Fprintf(d.f, "\n")
}

func dumpDirByte(dir string) byte {
	switch dir {
	case "c2s":
		return 0
	case "s2c":
		return 1
	default:
		return 2
	}
}

// OnRows 记录透视当时上屏的解析结果(只在新数据上屏时调用),
// 和上面的消息放在一起,便于对照「报文里有什么 / 透视显示了什么」。
func (d *captureDumper) OnRows(r row) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f == nil {
		return
	}
	nature := r.Nature
	if nature == "" {
		nature = "-"
	}
	if r.NaturePos != "" && r.NatureNeg != "" {
		nature += fmt.Sprintf("(%s↑ %s↓)", r.NaturePos, r.NatureNeg)
	}
	fmt.Fprintf(d.f, "----- 透视上屏 %s -----\n", time.Now().Format("2006-01-02 15:04:05.000"))
	fmt.Fprintf(d.f, "名称: %s\n", r.Name)
	fmt.Fprintf(d.f, "等级: %d\n", r.Level)
	fmt.Fprintf(d.f, "性格: %s\n", nature)
	fmt.Fprintf(d.f, "身高: %s m\n", fmtHeight(r.HeightCM))
	fmt.Fprintf(d.f, "体重: %s kg\n", fmtWeight(r.WeightG))
	fmt.Fprintf(d.f, "声音: %+d\n", r.Voice)
	fmt.Fprintf(d.f, "血脉: %d\n", r.Blood)
	fmt.Fprintf(d.f, "消息时间: %s\n\n", r.At.Format("2006-01-02 15:04:05"))
}

// Close 写结束标记并关闭文件;重复调用无副作用。
func (d *captureDumper) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.f == nil {
		return
	}
	binSize := d.binOffset
	if d.bin != nil {
		if st, err := d.bin.Stat(); err == nil {
			binSize = st.Size()
		}
	}
	fmt.Fprintf(d.f, "===== 结束 %s,共 %d 条消息(跳过 %d 条空消息) =====\n",
		time.Now().Format("2006-01-02 15:04:05"), d.msgs, d.all-d.msgs)
	fmt.Fprintf(d.f, "原始解密数据: %s(%d 字节)\n", filepath.Base(d.binPath), binSize)
	_ = d.f.Sync()
	_ = d.f.Close()
	d.f = nil
	if d.bin != nil {
		_ = d.bin.Sync()
		_ = d.bin.Close()
		d.bin = nil
	}
	log.Printf("抓包数据已写入: %s + %s(%d 条消息)", d.path, d.binPath, d.msgs)
}
