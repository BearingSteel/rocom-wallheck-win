// Package nature 是「性格」的权威对照表:性格 id → 名字 + 增益/减益的六维。
//
// id 与游戏 NATURE_CONF / PetData.#7 一致(30 种),增益/减益维度取自 rocom-parse 的
// gen_gamedata.py NATURE_TABLE(按名字匹配的权威表),与实测一致:
// 狮鹫(PetData.nature=21)在游戏里显示「胆小」,本表 21 也是胆小。
//
// 六维编号(见 rocom-capture internal/pet/model.go):1=生命 2=物攻 3=魔攻 4=物防 5=魔防 6=速度。
package nature

import "fmt"

// 六维编号。
const (
	AttrHP    = 1
	AttrAtk   = 2
	AttrSpAtk = 3
	AttrDef   = 4
	AttrSpDef = 5
	AttrSpeed = 6
)

// Nature 是一种性格。
type Nature struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
	Pos  int    `json:"pos"` // 增益维度(六维编号)
	Neg  int    `json:"neg"` // 减益维度
}

// table 是 id → 性格。按增益维度分组列出来(与游戏显示顺序一致)。
var table = map[uint32]Nature{
	// 物攻增益
	1: {1, "大胆", AttrAtk, AttrDef},
	2: {2, "固执", AttrAtk, AttrSpAtk},
	3: {3, "调皮", AttrAtk, AttrSpDef},
	4: {4, "勇敢", AttrAtk, AttrSpeed},
	5: {5, "逞强", AttrAtk, AttrHP},
	// 物防增益
	6:  {6, "稳重", AttrDef, AttrAtk},
	7:  {7, "天真", AttrDef, AttrSpAtk},
	8:  {8, "懒散", AttrDef, AttrSpDef},
	9:  {9, "悠闲", AttrDef, AttrSpeed},
	10: {10, "坦率", AttrDef, AttrHP},
	// 魔攻增益
	11: {11, "聪明", AttrSpAtk, AttrAtk},
	12: {12, "专注", AttrSpAtk, AttrDef},
	13: {13, "偏执", AttrSpAtk, AttrSpDef},
	14: {14, "冷静", AttrSpAtk, AttrSpeed},
	15: {15, "理性", AttrSpAtk, AttrHP},
	// 魔防增益
	16: {16, "警惕", AttrSpDef, AttrAtk},
	17: {17, "温顺", AttrSpDef, AttrDef},
	18: {18, "害羞", AttrSpDef, AttrSpAtk},
	19: {19, "慎重", AttrSpDef, AttrSpeed},
	20: {20, "焦虑", AttrSpDef, AttrHP},
	// 速度增益
	21: {21, "胆小", AttrSpeed, AttrAtk},
	22: {22, "急躁", AttrSpeed, AttrDef},
	23: {23, "开朗", AttrSpeed, AttrSpAtk},
	24: {24, "莽撞", AttrSpeed, AttrSpDef},
	25: {25, "热情", AttrSpeed, AttrHP},
	// 生命增益
	26: {26, "沉默", AttrHP, AttrAtk},
	27: {27, "忧郁", AttrHP, AttrDef},
	28: {28, "平和", AttrHP, AttrSpAtk},
	29: {29, "粗心", AttrHP, AttrSpDef},
	30: {30, "踏实", AttrHP, AttrSpeed},
}

// Get 按 id 取性格。
func Get(id uint32) (Nature, bool) {
	n, ok := table[id]
	return n, ok
}

// Name 返回性格名;未知返回空串。
func Name(id uint32) string {
	if n, ok := table[id]; ok {
		return n.Name
	}
	return ""
}

// AttrName 返回六维名字。
func AttrName(id int) string {
	switch id {
	case AttrHP:
		return "生命"
	case AttrAtk:
		return "物攻"
	case AttrSpAtk:
		return "魔攻"
	case AttrDef:
		return "物防"
	case AttrSpDef:
		return "魔防"
	case AttrSpeed:
		return "速度"
	}
	return ""
}

// Effect 返回「↑增益 ↓减益」的短文案,如 "↑速度 ↓物攻"。
func (n Nature) Effect() string {
	return fmt.Sprintf("↑%s ↓%s", AttrName(n.Pos), AttrName(n.Neg))
}

// Label 返回「胆小 ↑速度 ↓物攻」这样的一行文案;未知 id 返回 "未知(<id>)"。
func Label(id uint32) string {
	if n, ok := table[id]; ok {
		return n.Name + " " + n.Effect()
	}
	if id == 0 {
		return ""
	}
	return fmt.Sprintf("未知(%d)", id)
}

// Count 返回表里性格条数(应为 30)。
func Count() int { return len(table) }
