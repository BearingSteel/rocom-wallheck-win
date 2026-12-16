// Package opname 维护「应用层 opcode → ZoneSvrCmd 枚举名」的名字表。
//
// 全量 1447 条枚举名来自游戏描述符(all.pb)的生成物 rocom-parse/build/pbdesc/opname.json,
// 不在仓库里;本包内置的是 rocom-capture / rocom-parse 文档与源码里出现过的那批常用 opcode
// (足够读懂一次登录/宠物/场景会话)。若手上有生成物,可用 -opnames <opname.json> 覆盖/补齐。
package opname

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
)

// builtin 是内置 opcode 名称表(取自 rocom-capture/rocom-parse 的文档与源码常量)。
var builtin = map[uint16]string{
	0x0101: "ZONE_LOGIN_REQ",
	0x0102: "ZONE_LOGIN_RSP",
	0x0133: "ZONE_SCENE_MOVE_REQ",
	0x0137: "ZONE_SCENE_NPC_NEXT_ACT_REQ",
	0x013f: "ZONE_SCENE_HEARTBEAT_RESULT_NTY",
	0x014a: "ZONE_SCENE_CLIENT_ENTER_SCENE_FINISH_NTY_ACK",
	0x0152: "ZONE_ENTER_SCENE_RSP",
	0x015c: "ZONE_SCENE_TELEPORT_NOTIFY",
	0x0160: "ZONE_PLAYER_SYNC_NOTIFY",
	0x0164: "ZONE_USE_BAG_ITEM_RSP",
	0x01ae: "ZONE_PET_EVOLUTE_RSP",
	0x01c5: "ZONE_PET_FREE_RSP",
	0x0203: "ZONE_SCENE_END_THROW_RSP",
	0x0243: "ZONE_GOODS_REWARD_NOTIFY",
	0x0262: "ZONE_SHOP_BUY_ITEM_RSP",
	0x0272: "ZONE_SCENE_NPC_PENDANT_INTERACT_REQ",
	0x0273: "ZONE_SCENE_NPC_PENDANT_INTERACT_RSP",
	0x0338: "ZONE_SCENE_TEAM_BATTLE_INFO_QUERY_RSP",
	0x0375: "ZONE_SCENE_QUERY_BOSS_NPC_INFO_RSP",
	0x0376: "ZONE_SCENE_SPEC_FLOWER_SEED_INFO_NTY",
	0x039d: "ZONE_SCENE_PLAYER_VISIT_INFO_SYNC_NOTIFY",
	0x0403: "ZONE_UPDATE_PET_COLLECT_TAG_RSP",
	0x0413: "ZONE_SCENE_PLAY_ACTS_BATCH_NOTIFY",
	0x0414: "ZONE_SCENE_PLAY_ACTS_NOTIFY",
	0x132c: "ZONE_BATTLE_FINISH_NOTIFY",
	0x1344: "ZONE_GET_BAG_ITEM_INFO_BY_PAGE_RSP",
	0x1345: "ZONE_GET_PET_INFO_BY_PAGE_REQ",
	0x1346: "ZONE_GET_PET_INFO_BY_PAGE_RSP",
	0x141e: "ZONE_PET_MEDAL_COMMON_RSP",
	0x1505: "ZONE_SCENE_CLIENT_CAVE_STATE_NOTIFY",
	0x1808: "ZONE_TOGETHER_CATCH_PET_FOR_GIFTING_RSP",
	0x1838: "ZONE_SCENE_CLIENT_CAVE_STATE_REQ",
	0x1883: "ZONE_PET_BOX_UNLOCK_RSP",
	0x1888: "ZONE_PET_BOX_CHANGE_PET_RSP",
	0x1891: "ZONE_PET_BOX_SETTING_UP_RSP",
	0x1893: "ZONE_PET_BOX_SET_MARK_TYPE_RSP",
	0x1983: "ZONE_SCENE_THROW_CATCH_FINISH_RSP",
}

// Table 是查名用的名字表(内置 + 可选外部文件)。
type Table struct {
	names  map[uint16]string
	source string
}

// New 返回内置名字表。
func New() *Table {
	m := make(map[uint16]string, len(builtin))
	for k, v := range builtin {
		m[k] = v
	}
	return &Table{names: m, source: "内置"}
}

// Len 返回名字表条目数。
func (t *Table) Len() int { return len(t.names) }

// Source 返回名字表来源描述(内置 / 外部文件名)。
func (t *Table) Source() string { return t.source }

// Name 返回 opcode 的枚举名,未知返回空串。
func (t *Table) Name(op uint16) string { return t.names[op] }

// Names 返回全表副本(调用方只读)。
func (t *Table) Names() map[uint16]string {
	m := make(map[uint16]string, len(t.names))
	for k, v := range t.names {
		m[k] = v
	}
	return m
}

// Load 从 JSON 文件补充/覆盖名字表。文件格式与 rocom-parse 的生成物一致:
//
//	{"258": "ZONE_LOGIN_RSP", "4934": "ZONE_GET_PET_INFO_BY_PAGE_RSP"}
//
// 也接受键写成十六进制(如 "0x102")的写法。
func (t *Table) Load(path string) error {
	blob, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var raw map[string]string
	if err := json.Unmarshal(blob, &raw); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	n := 0
	for k, v := range raw {
		var op uint64
		if len(k) > 2 && (k[:2] == "0x" || k[:2] == "0X") {
			op, err = strconv.ParseUint(k[2:], 16, 16)
		} else {
			op, err = strconv.ParseUint(k, 10, 16)
		}
		if err != nil {
			continue
		}
		t.names[uint16(op)] = v
		n++
	}
	t.source = fmt.Sprintf("内置 + %s(%d 条)", path, n)
	return nil
}

// List 按 opcode 升序返回全部条目,供界面的 opcode 筛选下拉用。
func (t *Table) List() []Entry {
	out := make([]Entry, 0, len(t.names))
	for op, name := range t.names {
		out = append(out, Entry{Opcode: op, Name: name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Opcode < out[j].Opcode })
	return out
}

// Entry 是名字表的一条。
type Entry struct {
	Opcode uint16 `json:"opcode"`
	Name   string `json:"name"`
}
