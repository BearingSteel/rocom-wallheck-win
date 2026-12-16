package sniff

import (
	"encoding/hex"
	"strconv"
	"time"

	"github.com/whoisnian/rocom-parse/capture"
	"github.com/whoisnian/rocom-parse/gcp"
)

// RemoteMsg 是一条「上传到云端」的消息:只带解密后的明文与应用体(hex),
// 云端用 IngestRemote 重新装回采集器,效果与本地抓到时完全一致。
type RemoteMsg struct {
	Time     time.Time `json:"time"`
	Dir      string    `json:"dir"` // c2s / s2c
	Opcode   uint16    `json:"opcode"`
	Session  string    `json:"session"`
	PlainHex string    `json:"plainHex,omitempty"`
	AppHex   string    `json:"appHex,omitempty"`
	Client   string    `json:"client,omitempty"` // 哪台机器抓的(仅展示/排查)
	// Account 是本地端推断的账号键(UID:xxx);云端没抓到这个会话的登录回包时用它归集。
	Account string `json:"account,omitempty"`
}

// RemoteOf 把一条本地消息转成可上传的形式。
func (m *Msg) RemoteOf(origin string) RemoteMsg {
	return RemoteMsg{
		Time: m.Time, Dir: m.Dir, Opcode: m.Opcode, Session: m.Session,
		PlainHex: hex.EncodeToString(m.plain), AppHex: hex.EncodeToString(m.app),
		Client: origin, Account: m.account,
	}
}

// IngestRemote 把云端收到的消息装回采集器(走与本地抓包完全相同的处理链路:
// 入缓冲、统计、广播、账号归集)。返回成功入队条数。
func (c *Collector) IngestRemote(msgs []RemoteMsg) int {
	n := 0
	for _, rm := range msgs {
		plain, err := hex.DecodeString(rm.PlainHex)
		if err != nil {
			continue
		}
		app, err := hex.DecodeString(rm.AppHex)
		if err != nil {
			continue
		}
		dir := gcp.C2S
		if rm.Dir == "s2c" {
			dir = gcp.S2C
		}
		t := rm.Time
		if t.IsZero() {
			t = time.Now()
		}
		// 上传失败重试会重复送同一批:按 (会话|方向|opcode|时间) 去重。
		if c.remoteSeen(rm.Session, rm.Dir, rm.Opcode, t) {
			continue
		}
		c.add(capture.Message{
			Time:      t,
			Direction: dir,
			Opcode:    rm.Opcode,
			Session:   rm.Session,
			Plain:     plain,
			AppBody:   app,
		})
		n++
	}
	return n
}

// remoteSeen 记录已处理过的远端消息,避免重试造成重复入库。
func (c *Collector) remoteSeen(session, dir string, opcode uint16, t time.Time) bool {
	key := session + "|" + dir + "|" + strconv.FormatUint(uint64(opcode), 10) + "|" + t.UTC().Format(time.RFC3339Nano)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.remoteKeys == nil {
		c.remoteKeys = map[string]struct{}{}
	}
	if _, ok := c.remoteKeys[key]; ok {
		return true
	}
	if len(c.remoteKeys) > 200000 {
		c.remoteKeys = map[string]struct{}{}
	}
	c.remoteKeys[key] = struct{}{}
	return false
}

// SetRemoteSink 设置「本地抓到消息后往哪送」;nil 表示只做本地。
func (c *Collector) SetRemoteSink(fn func(RemoteMsg)) {
	c.mu.Lock()
	c.sink = fn
	c.mu.Unlock()
}
