// Package sniff 是抓包结果的采集层:把 rocom-parse capture.Engine 吐出的解密消息收进
// 有界环形缓冲,维护连接表/密钥事件/opcode 统计,并向 Web 界面广播(SSE)。
package sniff

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/whoisnian/rocom-parse/capture"
	"github.com/whoisnian/rocom-parse/gcp"

	"rocomsniff/internal/opname"
	"rocomsniff/internal/pbwire"
)

// 账号归属相关的 opcode
const (
	OpLoginRsp = 0x0102 // 登录回包:AppBody → #2 → #1 → {#1=user_id, #3=nickname}
)

// Config 是采集配置。
type Config struct {
	BufSize  int           // 环形缓冲最多保留多少条消息
	MaxBytes int64         // 环形缓冲最多占用多少字节消息体
	MaxBody  int           // 单条消息最多保存多少字节(超出截断,仍保留长度信息)
	Names    *opname.Table // opcode 名字表
	// NameByConf 按配置 id 查精灵名(由使用方的 pet_ranges.txt 提供);nil 时不补名字。
	NameByConf func(uint32) string
	// DragonConf / DragonBase 是龙棋士伪装的配置号(由使用方从 pet_ranges.txt 读取)。
	DragonConf uint32
	DragonBase uint32
	// OnMsg 在每条解密消息入库后同步回调(调试版落盘用)。
	// 回调运行在抓包协程里,必须尽快返回,不能阻塞。
	OnMsg func(*Msg)
}

// Msg 是一条解密后的应用层消息。
type Msg struct {
	ID       uint64    `json:"id"`
	Time     time.Time `json:"time"`
	Dir      string    `json:"dir"` // c2s / s2c
	Opcode   uint16    `json:"opcode"`
	Name     string    `json:"name,omitempty"`
	Session  string    `json:"session"`
	Server   string    `json:"server"`
	Client   string    `json:"client"`
	Seq      uint32    `json:"seq,omitempty"` // s2c internal header [6:10] 的响应序号
	PlainLen int       `json:"plainLen"`
	AppLen   int       `json:"appLen"`
	Trunc    bool      `json:"trunc,omitempty"` // 消息体过大,只保留了前 MaxBody 字节

	plain   []byte // 完整解密明文(含 internal header)
	app     []byte // 剥离 internal header 后的 protobuf body
	account string // 这条消息所属账号(上传时带上,云端据此归集)
}

// Plain 返回解密明文(可能因超限被截断)。
func (m *Msg) Plain() []byte { return m.plain }

// App 返回应用层 body(可能因超限被截断)。
func (m *Msg) App() []byte { return m.app }

// KeyEvent 是一次会话密钥的获取记录。
type KeyEvent struct {
	Time    time.Time `json:"time"`
	Session string    `json:"session"`
	Key     string    `json:"key"` // hex
}

// Conn 是一条 GCP 连接(一个 TCP 会话)的统计。
type Conn struct {
	Session string    `json:"session"`
	Server  string    `json:"server"`
	Client  string    `json:"client"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Count   int       `json:"count"`
	C2S     int       `json:"c2s"`
	S2C     int       `json:"s2c"`
	Key     string    `json:"key,omitempty"`
	KeyTime time.Time `json:"keyTime,omitempty"`
	HasKey  bool      `json:"hasKey"`
	Account string    `json:"account,omitempty"` // 这条连接登录到的账号键
}

// OpStat 是单个 opcode 的统计。
type OpStat struct {
	Opcode uint16 `json:"opcode"`
	Name   string `json:"name,omitempty"`
	C2S    int    `json:"c2s"`
	S2C    int    `json:"s2c"`
	Total  int    `json:"total"`
	MinLen int    `json:"minLen"`
	MaxLen int    `json:"maxLen"`
}

// Source 是一个抓包源(网卡 / pcap 文件),同时实现 gopacket.PacketDataSource 以统计读包量。
type Source struct {
	Name   string // 展示用名字
	Kind   string // live / pcap
	Device string // 设备名或文件路径
	Link   string // 链路层类型名

	Packets atomic.Int64
	Bytes   atomic.Int64

	errMu  sync.Mutex
	errTxt string

	r gopacket.PacketDataSource // 真正读包的实现(网卡句柄 / pcap 文件)
}

// NewSource 创建一个抓包源包装器。
func NewSource(name, kind, device, link string) *Source {
	return &Source{Name: name, Kind: kind, Device: device, Link: link}
}

// SetInner 装配真正的读包实现,返回自身便于链式调用。
func (s *Source) SetInner(r gopacket.PacketDataSource) *Source {
	s.r = r
	return s
}

// ReadPacketData 实现 gopacket.PacketDataSource,顺带累计读到的帧数/字节数。
func (s *Source) ReadPacketData() (data []byte, ci gopacket.CaptureInfo, err error) {
	if s.r == nil {
		return nil, ci, fmt.Errorf("source %s: 未装配内部读取器", s.Name)
	}
	data, ci, err = s.r.ReadPacketData()
	if err != nil {
		if err != io.EOF { // 正常读完(离线回放结束)不算错误
			s.SetErr(err.Error())
		}
		return nil, ci, err
	}
	if len(data) > 0 {
		s.Packets.Add(1)
		s.Bytes.Add(int64(len(data)))
	}
	return data, ci, nil
}

// SetErr 记录最近一次读包错误(界面展示用)。
func (s *Source) SetErr(msg string) {
	s.errMu.Lock()
	s.errTxt = msg
	s.errMu.Unlock()
}

// Err 返回最近一次读包错误。
func (s *Source) Err() string {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.errTxt
}

// Collector 汇总所有抓包源的消息。
type Collector struct {
	cfg   Config
	hub   *Hub
	names *opname.Table

	mu      sync.Mutex
	buf     []*Msg // 环形缓冲(长度固定为 cfg.BufSize)
	head    int
	count   int
	nextID  uint64
	bytes   int64
	evicted uint64
	total   uint64

	keys  []KeyEvent
	conns map[string]*Conn
	order []string
	stats map[uint16]*OpStat

	engines []*capture.Engine
	sources []*Source

	started time.Time
	mode    string
	origin  string // 本机标识,上传时带上

	onMsg      func(*Msg)          // 每条解密消息的回调(调试落盘用,可为 nil)
	nameByConf func(uint32) string // 配置 id → 精灵名(来自 pet_ranges.txt)
	dragonConf uint32
	dragonBase uint32
	uid        uint32          // 最近一次登录回包里的 user_id(自己的 uid)
	uids       map[uint32]bool // 本次抓包里登录过的所有账号(多账号透视要按会话分别处理)
	selfActor  string          // 本人场景 actor id(0x0152/0x015c 里 #2 与 #3=uid 配对得到)

	// sink 非空时,每条消息额外送一份到云端(-remote)
	sink func(RemoteMsg)

	// 云端可见性:哪些 IP 上传过数据、哪些 IP 额外放行
	uploaders    uploaderSet
	extraViewIPs []string

	// remoteKeys 用于云端去重(上传失败重试会重复送同一批)
	remoteKeys map[string]struct{}
}

// New 创建采集器。
func New(cfg Config) *Collector {
	if cfg.BufSize <= 0 {
		cfg.BufSize = 3000
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 64 << 20
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.Names == nil {
		cfg.Names = opname.New()
	}
	return &Collector{
		cfg:        cfg,
		hub:        NewHub(),
		names:      cfg.Names,
		buf:        make([]*Msg, cfg.BufSize),
		conns:      make(map[string]*Conn),
		stats:      make(map[uint16]*OpStat),
		started:    time.Now(),
		nextID:     1, // 从 1 开始:0 留给「比所有消息都早」的 since 语义
		onMsg:      cfg.OnMsg,
		nameByConf: cfg.NameByConf,
		dragonConf: cfg.DragonConf,
		dragonBase: cfg.DragonBase,
		uids:       map[uint32]bool{},
	}
}

// Hub 返回 SSE 广播器。
func (c *Collector) Hub() *Hub { return c.hub }

// Names 返回 opcode 名字表。
func (c *Collector) Names() *opname.Table { return c.names }

// SetMode 记录运行模式(live / pcap),供界面显示。
func (c *Collector) SetMode(m string) {
	c.mu.Lock()
	c.mode = m
	c.mu.Unlock()
}

// AddEngine 登记一个抓包引擎(用于读取丢包计数),并开始消费它的消息。
func (c *Collector) AddEngine(e *capture.Engine) {
	c.mu.Lock()
	c.engines = append(c.engines, e)
	c.mu.Unlock()
	go c.consume(e.Out)
}

// AddSource 登记一个抓包源。
func (c *Collector) AddSource(s *Source) {
	c.mu.Lock()
	c.sources = append(c.sources, s)
	c.mu.Unlock()
}

func (c *Collector) consume(ch <-chan capture.Message) {
	for m := range ch {
		c.add(m)
	}
}

// add 把一条引擎消息收进缓冲、广播,并做账号相关的数据归集。
func (c *Collector) add(m capture.Message) {
	msg := &Msg{
		Time:     m.Time,
		Dir:      m.Direction.String(),
		Opcode:   m.Opcode,
		Name:     c.names.Name(m.Opcode),
		Session:  m.Session,
		PlainLen: len(m.Plain),
		AppLen:   len(m.AppBody),
	}
	msg.Server, msg.Client = splitSession(m.Session)
	if m.Direction == gcp.S2C && len(m.Plain) >= 10 {
		msg.Seq = uint32(m.Plain[6])<<24 | uint32(m.Plain[7])<<16 | uint32(m.Plain[8])<<8 | uint32(m.Plain[9])
	}
	plain, app := m.Plain, m.AppBody
	if len(app) > c.cfg.MaxBody {
		app = app[:c.cfg.MaxBody]
		msg.Trunc = true
	}
	msg.app = app
	msg.plain = plain

	c.mu.Lock()
	msg.ID = c.nextID
	c.nextID++
	c.total++
	c.pushLocked(msg)
	c.bumpStatLocked(msg)
	c.touchConnLocked(msg)
	c.mu.Unlock()

	c.hub.Broadcast(map[string]any{"type": "msg", "data": msg.summary()})

	// 同步到云端(非阻塞:上传端自己排队,丢包也不影响本地抓包)
	c.mu.Lock()
	sink := c.sink
	c.mu.Unlock()
	if sink != nil {
		sink(msg.RemoteOf(c.origin))
	}

	c.collectSelf(m)

	// 调试落盘钩子:放在最后,保证消息已经入库且账号字段已补全。
	if c.onMsg != nil {
		c.onMsg(msg)
	}
}

// parseLogin 从 ZONE_LOGIN_RSP(0x0102)取 (user_id, 昵称)。
// 路径:AppBody → #2(LoginData) → #1(base) → {#1=user_id(varint), #3=nickname(str)}。
func parseLogin(body []byte) (uid uint32, name string, ok bool) {
	dec := pbwire.Decode(body, false)
	for _, f := range dec.Fields {
		if f.Num != 2 || f.Kind != "msg" {
			continue
		}
		for _, g := range f.Children {
			if g.Num != 1 || g.Kind != "msg" {
				continue
			}
			for _, h := range g.Children {
				switch {
				case h.Num == 1 && h.Kind == "varint" && uid == 0:
					uid = uint32(h.U)
				case h.Num == 3 && h.Kind == "str":
					name = h.Value
				}
			}
		}
	}
	return uid, name, uid != 0
}

// collectSelf 记住自己的 uid 和场景 actor(多账号时用来区分「我的战斗」和别人的)。
func (c *Collector) collectSelf(m capture.Message) {
	if m.Opcode == OpLoginRsp {
		if uid, _, ok := parseLogin(m.AppBody); ok {
			c.mu.Lock()
			c.uid = uid
			if c.uids == nil {
				c.uids = map[uint32]bool{}
			}
			c.uids[uid] = true
			c.mu.Unlock()
		}
	}
	if m.Opcode == OpEnterSceneRsp || m.Opcode == OpTeleportNotify {
		c.mu.Lock()
		want := c.uid
		c.mu.Unlock()
		if actor, uid, ok := parseActorUID(m.AppBody, want); ok {
			c.mu.Lock()
			if c.uid == 0 {
				c.uid = uid
			}
			if c.uid == uid {
				c.selfActor = actor
			}
			c.mu.Unlock()
		}
	}
}

func (c *Collector) pushLocked(m *Msg) {
	cost := int64(len(m.app) + len(m.plain))
	for c.count > 0 && c.bytes+cost > c.cfg.MaxBytes {
		old := c.buf[c.head]
		c.bytes -= int64(len(old.app) + len(old.plain))
		c.buf[c.head] = nil
		c.head = (c.head + 1) % len(c.buf)
		c.count--
		c.evicted++
	}
	if c.count == len(c.buf) { // 满了:覆盖最旧
		old := c.buf[c.head]
		c.bytes -= int64(len(old.app) + len(old.plain))
		c.buf[c.head] = m
		c.head = (c.head + 1) % len(c.buf)
		c.evicted++
	} else {
		c.buf[(c.head+c.count)%len(c.buf)] = m
		c.count++
	}
	c.bytes += cost
}

func (c *Collector) bumpStatLocked(m *Msg) {
	s := c.stats[m.Opcode]
	if s == nil {
		s = &OpStat{Opcode: m.Opcode, Name: m.Name, MinLen: m.AppLen, MaxLen: m.AppLen}
		c.stats[m.Opcode] = s
	}
	s.Total++
	if m.Dir == "c2s" {
		s.C2S++
	} else {
		s.S2C++
	}
	if m.AppLen < s.MinLen {
		s.MinLen = m.AppLen
	}
	if m.AppLen > s.MaxLen {
		s.MaxLen = m.AppLen
	}
	if s.Name == "" {
		s.Name = m.Name
	}
}

func (c *Collector) touchConnLocked(m *Msg) {
	conn := c.conns[m.Session]
	if conn == nil {
		conn = &Conn{Session: m.Session, Server: m.Server, Client: m.Client, First: m.Time}
		c.conns[m.Session] = conn
		c.order = append(c.order, m.Session)
	}
	conn.Last = m.Time
	conn.Count++
	if m.Dir == "c2s" {
		conn.C2S++
	} else {
		conn.S2C++
	}
}

// SaveKey 实现 capture.KeyStore:引擎在 0x1002 ACK 里解出会话密钥时回调。
func (c *Collector) SaveKey(connID string, key []byte) {
	ev := KeyEvent{Time: time.Now(), Session: connID, Key: hex.EncodeToString(key)}
	c.mu.Lock()
	c.keys = append(c.keys, ev)
	if len(c.keys) > 500 {
		c.keys = c.keys[len(c.keys)-500:]
	}
	if conn := c.conns[connID]; conn != nil {
		conn.HasKey = true
		conn.Key = ev.Key
		conn.KeyTime = ev.Time
	}
	c.mu.Unlock()
	c.hub.Broadcast(map[string]any{"type": "key", "data": ev})
}

// LoadKey 实现 capture.KeyStore:本工具不缓存会话密钥,重启后需重新登录。
func (c *Collector) LoadKey(connID string) ([]byte, bool) { return nil, false }

func (m *Msg) summary() map[string]any {
	return map[string]any{
		"id":       m.ID,
		"time":     m.Time,
		"dir":      m.Dir,
		"opcode":   m.Opcode,
		"name":     m.Name,
		"session":  m.Session,
		"client":   m.Client,
		"server":   m.Server,
		"seq":      m.Seq,
		"plainLen": m.PlainLen,
		"appLen":   m.AppLen,
		"trunc":    m.Trunc,
	}
}

// Summary 返回轻量视图(供 HTTP API 与 SSE 使用)。
func (m *Msg) Summary() map[string]any { return m.summary() }

// Get 按 ID 查一条消息(含消息体),不存在返回 nil。
func (c *Collector) Get(id uint64) *Msg {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := 0; i < c.count; i++ {
		if m := c.buf[(c.head+i)%len(c.buf)]; m != nil && m.ID == id {
			return m
		}
	}
	return nil
}

// ListOptions 是列表查询条件。
type ListOptions struct {
	Since   uint64 // 只返回 ID > Since 的消息
	Limit   int    // 最多返回多少条(从新到旧取,最终按 ID 升序返回)
	Dir     string // c2s / s2c / 空
	Opcode  int    // 负数表示按 opcode 过滤;0 也是合法 opcode,故「不过滤」要显式传 -1
	Session string
}

// List 按条件返回消息摘要(按 ID 升序)。
func (c *Collector) List(opt ListOptions) []map[string]any {
	if opt.Limit <= 0 {
		opt.Limit = 500
	}
	c.mu.Lock()
	out := make([]map[string]any, 0, opt.Limit)
	for i := c.count - 1; i >= 0 && len(out) < opt.Limit; i-- {
		m := c.buf[(c.head+i)%len(c.buf)]
		if m == nil || m.ID <= opt.Since {
			continue
		}
		if opt.Dir != "" && m.Dir != opt.Dir {
			continue
		}
		if opt.Opcode >= 0 && int(m.Opcode) != opt.Opcode {
			continue
		}
		if opt.Session != "" && m.Session != opt.Session {
			continue
		}
		out = append(out, m.summary())
	}
	c.mu.Unlock()
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Keys 返回最近的密钥事件。
func (c *Collector) Keys() []KeyEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]KeyEvent, len(c.keys))
	copy(out, c.keys)
	return out
}

// Conns 返回连接表(按首次出现顺序)。
func (c *Collector) Conns() []Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Conn, 0, len(c.order))
	for _, id := range c.order {
		if conn := c.conns[id]; conn != nil {
			out = append(out, *conn)
		}
	}
	return out
}

// Stats 返回按消息数倒序的 opcode 统计。
func (c *Collector) Stats() []OpStat {
	c.mu.Lock()
	out := make([]OpStat, 0, len(c.stats))
	for _, s := range c.stats {
		out = append(out, *s)
	}
	c.mu.Unlock()
	sortStats(out)
	return out
}

// Info 是采集器的汇总信息(供界面顶栏)。
func (c *Collector) Info() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var noKey, badKey int
	for _, e := range c.engines {
		noKey += e.NoKeyDropped()
		badKey += e.BadKeyDropped()
	}
	srcs := make([]map[string]any, 0, len(c.sources))
	for _, s := range c.sources {
		srcs = append(srcs, map[string]any{
			"name": s.Name, "kind": s.Kind, "device": s.Device, "link": s.Link,
			"packets": s.Packets.Load(), "bytes": s.Bytes.Load(), "err": s.Err(),
		})
	}
	out := map[string]any{
		"mode":     c.mode,
		"started":  c.started,
		"uptime":   int64(time.Since(c.started).Seconds()),
		"total":    c.total,
		"kept":     c.count,
		"evicted":  c.evicted,
		"bytes":    c.bytes,
		"maxBytes": c.cfg.MaxBytes,
		"bufSize":  c.cfg.BufSize,
		"conns":    len(c.order),
		"noKey":    noKey,
		"badKey":   badKey,
		"sources":  srcs,
		"opcodes":  c.names.Len(),
		"names":    c.names.Source(),
	}
	return out
}

// splitSession 把 "server|client" 拆成两端。
func splitSession(s string) (server, client string) {
	a, b, ok := strings.Cut(s, "|")
	if !ok {
		return s, ""
	}
	return a, b
}

func sortStats(list []OpStat) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0; j-- {
			if list[j].Total > list[j-1].Total || (list[j].Total == list[j-1].Total && list[j].Opcode < list[j-1].Opcode) {
				list[j], list[j-1] = list[j-1], list[j]
				continue
			}
			break
		}
	}
}

// DescribeStats 生成一行统计文本(调试/日志用)。
func DescribeStats(list []OpStat) string {
	var sb strings.Builder
	for i, s := range list {
		if i > 0 {
			sb.WriteString(", ")
		}
		name := s.Name
		if name == "" {
			name = "?"
		}
		fmt.Fprintf(&sb, "0x%04x %s×%d", s.Opcode, name, s.Total)
	}
	return sb.String()
}

// Subscribers 返回当前连着实时通道(SSE)的界面数量。
// 本地模式下用它判断「窗口是不是还开着」:窗口关掉 → SSE 断开 → 进程退出。
func (c *Collector) Subscribers() int {
	if c.hub == nil {
		return 0
	}
	return c.hub.Subscribers()
}

// UID 返回最近一次登录回包里的 user_id(没抓到登录包时为 0)。
func (c *Collector) UID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uid
}

// confName 按配置 id 查精灵名(来自使用方注入的名字表)。
func (c *Collector) confName(conf uint32) string {
	if c.nameByConf == nil {
		return ""
	}
	return c.nameByConf(conf)
}

// UIDs 返回本次抓包里登录过的所有账号 uid(多账号时用来判断哪些战斗是自己的)。
func (c *Collector) UIDs() []uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]uint32, 0, len(c.uids))
	for uid := range c.uids {
		out = append(out, uid)
	}
	return out
}

// SelfActor 返回本人场景 actor id(没抓到进场景/传送包时为空)。
func (c *Collector) SelfActor() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.selfActor
}
