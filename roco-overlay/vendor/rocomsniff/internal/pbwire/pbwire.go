// Package pbwire 在「没有 .proto 定义」的前提下,把 protobuf 消息按 wire 格式解成可展示的字段树。
//
// 为什么自己解:游戏的消息体在线上是 protobuf,但完整的 1447 个 ZoneSvrCmd opcode 的 .proto 来自
// 解包数据,不在本仓库;本工具只要求「把解密的请求/响应原样看清楚」——字段名可以没有,字段号/类型/
// 值/嵌套结构必须准。
//
// 起点与终点(实测,见 rocom-parse docs/protocol.md 4):
//   - s2c:internal header 已在 capture.Engine 里剥掉(c2s 剥 8、s2c 剥 10),故 s2c 的 body 就是
//     protobuf,起点固定 0;
//   - c2s:body 里 opcode 之后还有 6 字节子头,故 protobuf 从偏移 6 起;子头长度若某版本变了,
//     会退回「在前 16 字节里挑解码最充分起点」的探测;
//   - protobuf 之后还有一段变长 trailer + `tsf4g` 尾,不属于该消息,故解析到「wire type/字段号
//     不合法」处即停,剩余字节按 trailer 展示。
package pbwire

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// wire type(protobuf 编码里的那 3 位)。
const (
	WireVarint  = 0
	WireFixed64 = 1
	WireBytes   = 2
	WireFixed32 = 5
)

// c2sSubHeader 是 c2s 消息在 opcode 之后、protobuf 之前的子头长度(实测 6 字节)。
const c2sSubHeader = 6

// tsf4gTail 是应用层消息的尾部标记;protobuf 与它之间是校验/路由 trailer。
var tsf4gTail = []byte("tsf4g")

// maxSafeJSONInt 是 JS 安全整数上限 2^53-1;超过它的 uint64 必须以字符串形式给前端,
// 否则 guid / actor_id 会被 JS 的 double 截断(家园小窝 guid 就是 19 位数)。
const maxSafeJSONInt = 1<<53 - 1

// Node 是解码树上的一个字段。
type Node struct {
	Num      int    `json:"num"`                // 字段号
	Wire     int    `json:"wire"`               // wire type
	Kind     string `json:"kind"`               // varint/fixed64/fixed32/msg/str/bytes/packed
	Value    string `json:"value,omitempty"`    // 展示用的值(十进制、字符串、hex)
	U        uint64 `json:"u,omitempty"`        // varint / fixed 的原始数值(仅 <= 2^53 时输出)
	UBig     string `json:"ubig,omitempty"`     // 超过 2^53 的 uint64(guid/actor_id),字符串保真
	Len      int    `json:"len,omitempty"`      // 该字段值占的字节数
	Children []Node `json:"children,omitempty"` // 嵌套消息
	Note     string `json:"note,omitempty"`     // 说明(如时间戳)
}

// Result 是一次解码的完整结果。
type Result struct {
	Start       int    `json:"start"`    // protobuf 起始偏移(相对 body)
	Consumed    int    `json:"consumed"` // 成功解码的字节数
	Total       int    `json:"total"`    // body 总长度
	Fields      []Node `json:"fields"`
	HeadHex     string `json:"headHex,omitempty"`     // 起始偏移之前的字节(c2s 子头)
	TailLen     int    `json:"tailLen"`               // 尾部 trailer 长度
	TrailerHex  string `json:"trailerHex,omitempty"`  // 尾部 trailer 预览
	Quality     int    `json:"quality"`               // 解码质量分(越高越可信)
	Exact       bool   `json:"exact"`                 // 是否解到了尾部标记
	Detected    bool   `json:"detected"`              // 起点是探测出来的(不是按方向固定的)
	Suspicious  bool   `json:"suspicious,omitempty"`  // 出现了离谱的字段号 ⇒ 起点几乎必然错位
	ChecksumLen int    `json:"checksumLen,omitempty"` // 被识别为「校验/路由 trailer」而摘出的字节数
}

// raw 是扫描出来的原始字段。
type raw struct {
	num  int
	wire int
	u    uint64
	data []byte
	size int // 整个字段(含 tag/长度)占的字节数
}

// scanned 是 scan 的结果。
type scanned struct {
	fields   []raw
	consumed int
}

// scan 从 b 的开头顺序解析字段,遇到非法 wire type/字段号/截断即停。
func scan(b []byte) scanned {
	var out []raw
	i := 0
	for i < len(b) {
		key, n := binary.Uvarint(b[i:])
		if n <= 0 {
			break
		}
		num, wire := int(key>>3), int(key&7)
		if num <= 0 || num > 536870911 {
			break
		}
		j := i + n
		switch wire {
		case WireVarint:
			v, m := binary.Uvarint(b[j:])
			if m <= 0 {
				return scanned{fields: out, consumed: i}
			}
			out = append(out, raw{num: num, wire: wire, u: v, size: m + n})
			j += m
		case WireFixed64:
			if j+8 > len(b) {
				return scanned{fields: out, consumed: i}
			}
			out = append(out, raw{num: num, wire: wire, u: binary.LittleEndian.Uint64(b[j:]), size: 8 + n})
			j += 8
		case WireBytes:
			ln, m := binary.Uvarint(b[j:])
			if m <= 0 || ln > uint64(len(b)-j-m) {
				return scanned{fields: out, consumed: i}
			}
			j += m
			out = append(out, raw{num: num, wire: wire, data: b[j : j+int(ln)], size: int(ln) + m + n})
			j += int(ln)
		case WireFixed32:
			if j+4 > len(b) {
				return scanned{fields: out, consumed: i}
			}
			out = append(out, raw{num: num, wire: wire, u: uint64(binary.LittleEndian.Uint32(b[j:])), size: 4 + n})
			j += 4
		default: // group(3/4)/7:本协议没用到,视为消息边界
			return scanned{fields: out, consumed: i}
		}
		i = j
	}
	return scanned{fields: out, consumed: i}
}

// Decode 解码一条应用层 body。c2s 为真表示这是客户端请求(protobuf 前有 6 字节子头)。
//
// s2c 的 internal header 已被 capture.Engine 剥掉,protobuf 必从 0 起,不做探测。
// c2s 的 protobuf 从 6 字节子头之后起(实测布局):若按 6 解出来后正好停在 tsf4g 尾之前,
// 就直接采用;否则(子头长度变了/前面还有填充)在前 16 字节内探测,优先「停在尾部标记前」
// 且质量分高的候选。
func Decode(b []byte, c2s bool) Result {
	if !c2s {
		return decodeAt(b, 0)
	}
	r := decodeAt(b, c2sSubHeader)
	if len(r.Fields) > 0 && r.Exact && !r.Suspicious {
		return r
	}
	// 兜底:候选须能解到尾部标记、且没有离谱字段号;满足条件的候选里取起点最小的那个
	// (错位的起点落在消息内部,虽然也可能解到尾部,但起点更靠后)。
	best := r
	found := false
	for s := 0; s <= min(16, len(b)); s++ {
		c := decodeAt(b, s)
		if len(c.Fields) == 0 || c.Suspicious {
			continue
		}
		switch {
		case !found:
			best, found = c, true
		case c.Exact && !best.Exact:
			best = c
		case c.Exact == best.Exact && c.Start < best.Start:
			best = c
		}
	}
	if !found {
		return r
	}
	best.Detected = best.Start != c2sSubHeader
	return best
}

// DecodeAt 从指定起点解码一段 body(供工具/测试逐个候选起点做对比)。
func DecodeAt(b []byte, start int) Result { return decodeAt(b, start) }

// decodeAt 从固定起点 s 解码,并算出尾部信息。
func decodeAt(b []byte, s int) Result {
	r := Result{Start: s, Total: len(b)}
	if s > len(b) {
		return r
	}
	// 只解到 tsf4g 尾标记之前(见 limitFor)。
	limit := limitFor(b, s)
	if limit < 0 {
		limit = 0
	}
	if limit > len(b)-s {
		limit = len(b) - s
	}
	sc := scan(b[s : s+limit])
	fields, consumed := sc.fields, sc.consumed

	// 真实流量的尾部结构是「protobuf + 校验/路由 trailer + tsf4g 尾」,而那段校验值
	// (实测 0/4/12/16 字节不等)常常恰好能被当成字段解出来。若它「读不出结构(blob)」或
	// 字段号离谱,且离尾标记很近,就把它摘掉按 trailer(校验值)展示——否则字段树里会多一个
	// 畸形字段,还连带把整条消息标成"字段号异常"。
	checksum := 0
	for n := 0; n < 4 && len(fields) > 0 && limit < len(b)-s; n++ {
		last := fields[len(fields)-1]
		if last.size > 24 || (!isBlob(last) && last.num <= maxFieldNum) {
			break
		}
		if limit-consumed > 32 { // 只有紧贴尾标记的那一小段才按校验值处理
			break
		}
		checksum += last.size
		fields = fields[:len(fields)-1]
		consumed -= last.size
	}

	r.Consumed = consumed
	r.ChecksumLen = checksum
	r.Quality = quality(fields)
	r.Fields = build(fields)
	for _, f := range fields {
		if f.num > maxFieldNum {
			r.Suspicious = true
			break
		}
	}
	if s > 0 {
		r.HeadHex = hexLimit(b[:s], 32)
	}
	rest := b[s+consumed:]
	r.TailLen = len(rest)
	if len(rest) > 0 {
		r.TrailerHex = hexLimit(rest, 48)
		// 见到 tsf4g 尾标记,说明字段边界是准的。
		r.Exact = indexTsf4g(rest) >= 0
	} else {
		r.Exact = true
	}
	return r
}

// limitFor 返回「protobuf 区域的结束偏移」(相对 b),即 tsf4g 尾标记的位置。
// 应用层 body 的尾部固定是 `tsf4g`,其后是最多 16 字节补齐;只解标记之前的部分,
// 否则那段 trailer 会被当成字段继续解,连标记本身都被"解"成畸形字段,整条消息就污染了。
func limitFor(b []byte, s int) int {
	if idx := lastIndexTsf4g(b[s:]); idx > 0 {
		return idx
	}
	return len(b) - s
}

// IndexTsf4g 返回 b 里 tsf4g 尾标记的下标(找不到返回 -1),供工具/界面判断尾部结构。
func IndexTsf4g(b []byte) int { return indexTsf4g(b) }

// lastIndexTsf4g 返回 b 里最后一个 tsf4g 尾标记的下标(找不到返回 -1)。
// 取最后一个:万一消息体里某个字符串恰好含 "tsf4g",真正的尾标记总在最后。
func lastIndexTsf4g(b []byte) int {
	want := string(tsf4gTail)
	for i := len(b) - len(want); i >= 0; i-- {
		if b[i] == tsf4gTail[0] && string(b[i:i+len(want)]) == want {
			return i
		}
	}
	return -1
}

// indexTsf4g 返回 b 里 tsf4g 尾标记的下标(找不到返回 -1)。
func indexTsf4g(b []byte) int {
	want := string(tsf4gTail)
	for i := 0; i+len(want) <= len(b); i++ {
		if b[i] == tsf4gTail[0] && string(b[i:i+len(want)]) == want {
			return i
		}
	}
	return -1
}

// isBlob 判断该字段是否是「读不出结构的二进制块」(校验值/trailer 的特征)。
func isBlob(f raw) bool {
	return f.wire == WireBytes && !isMsg(f.data) && !isText(f.data) && !isPackedVarint(f.data)
}

// maxFieldNum 是「合理的游戏 protobuf 字段号」上限。实际 all.pb 里的字段号都在几百以内;
// 一旦解出上千的字段号,几乎必然是起点错位(tag 字节被当成多字节 varint 连续读)。
const maxFieldNum = 2047

// quality 给一次解码打分:干净字段加分,无法解释的二进制 blob 与离谱的字段号重罚,
// 用于在候选起点里挑出最像真正 protobuf 的那个。
func quality(fields []raw) int {
	clean, blob, wild := 0, 0, 0
	for _, f := range fields {
		if f.num > maxFieldNum {
			wild++
			continue
		}
		if f.wire != WireBytes {
			clean++
			continue
		}
		if isBlob(f) {
			blob++
		} else {
			clean++
		}
	}
	return clean*2 - blob*5 - wild*30
}

// build 把原始字段转成展示节点(递归使用)。
func build(fields []raw) []Node {
	out := make([]Node, 0, len(fields))
	for _, f := range fields {
		n := Node{Num: f.num, Wire: f.wire, Len: f.size}
		switch f.wire {
		case WireVarint:
			n.Kind = "varint"
			n.U = f.u
			n.Value = fmt.Sprintf("%d", f.u)
			if f.u > maxSafeJSONInt {
				// 超过 2^53 的 uint64(guid / actor_id)在 JS 里会丢精度,单独给字符串保真。
				n.UBig = fmt.Sprintf("%d", f.u)
			}
			// protobuf 的 int32/int64 负数按 64 位补码编码成 10 字节 varint:解出来是接近 2^64
			// 的大数。家园/场景坐标正是这种(如 -33 编成 18446744073709550583)。
			if i := int64(f.u); i < 0 {
				if i >= -1<<31 {
					n.Note = fmt.Sprintf("int32 语义 = %d", i)
				} else {
					n.Note = fmt.Sprintf("int64 语义 = %d", i)
				}
			} else if f.u > 1_500_000_000 && f.u < 2_200_000_000 {
				n.Note = "疑似 unix 时间 " + time.Unix(int64(f.u), 0).Format("2006-01-02 15:04:05")
			} else if f.u >= 0x1000 && f.u < 0x10000 {
				n.Note = fmt.Sprintf("0x%04x", f.u)
			}
		case WireFixed64:
			n.Kind = "fixed64"
			n.U = f.u
			if f.u > maxSafeJSONInt {
				n.UBig = fmt.Sprintf("%d", f.u)
			}
			n.Value = fmt.Sprintf("0x%016x", f.u)
		case WireFixed32:
			n.Kind = "fixed32"
			n.U = f.u
			n.Value = fmt.Sprintf("0x%08x", f.u)
		case WireBytes:
			switch {
			case isMsg(f.data):
				n.Kind = "msg"
				sub := scan(f.data)
				n.Children = build(sub.fields)
				n.Value = fmt.Sprintf("%dB", len(f.data))
				if sub.consumed != len(f.data) {
					n.Note = fmt.Sprintf("尾部 %dB 未解析", len(f.data)-sub.consumed)
				}
			case isText(f.data):
				n.Kind = "str"
				n.Value = string(f.data)
				n.Len = len(f.data)
			case isPackedVarint(f.data):
				vals, _ := packedVarints(f.data)
				n.Kind = "packed"
				n.Value = joinUints(vals, 24)
				n.Note = fmt.Sprintf("packed varint ×%d", len(vals))
			default:
				n.Kind = "bytes"
				n.Value = hexLimit(f.data, 64)
				n.Len = len(f.data)
			}
		}
		out = append(out, n)
	}
	return out
}

// isMsg 判断 b 是否恰好能解成一段非空 protobuf(嵌套消息的判据)。
func isMsg(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sc := scan(b)
	return len(sc.fields) > 0 && sc.consumed == len(b)
}

// isText 判断 b 是否是给人看的字符串(UTF-8 且无控制字符)。
func isText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// isPackedVarint 判断 b 是否是一串紧凑 varint(protobuf packed repeated)。
func isPackedVarint(b []byte) bool {
	if len(b) < 2 {
		return false
	}
	vals, n := packedVarints(b)
	return n == len(b) && len(vals) > 0
}

// packedVarints 把 b 按 varint 顺序读出,返回已消费字节数。
func packedVarints(b []byte) ([]uint64, int) {
	var out []uint64
	i := 0
	for i < len(b) {
		v, n := binary.Uvarint(b[i:])
		if n <= 0 {
			return out, i
		}
		out = append(out, v)
		i += n
	}
	return out, i
}

func joinUints(vals []uint64, limit int) string {
	var sb strings.Builder
	for i, v := range vals {
		if i >= limit {
			sb.WriteString(fmt.Sprintf(" …(共 %d)", len(vals)))
			break
		}
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%d", v)
	}
	return sb.String()
}

// hexLimit 返回至多 n 个 hex 字符的预览。
func hexLimit(b []byte, n int) string {
	s := hex.EncodeToString(b)
	if len(s) > n {
		return "0x" + s[:n] + "…"
	}
	return "0x" + s
}
