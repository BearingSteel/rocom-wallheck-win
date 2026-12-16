package sniff

import (
	"fmt"
	"strings"
)

// DebugSummary 返回一条消息的「已解密、已解析」摘要,供调试版的 txt 索引使用。
//
// 完整解密数据不放在 txt 里(protobuf 转文本会膨胀数倍),
// 而是由调试版另写一份同名 .bin 原始字节;这里只给战斗/场景等关键字段,方便人看。
func (m *Msg) DebugSummary(ownerUID uint32, nameByConf func(uint32) string) string {
	if m == nil {
		return ""
	}
	switch m.Opcode {
	case OpLoginRsp:
		if uid, name, ok := parseLogin(m.App()); ok {
			return fmt.Sprintf("登录: uid=%d name=%s\n", uid, name)
		}
		return "登录: 解析不到 uid\n"

	case OpEnterSceneRsp, OpTeleportNotify:
		if actor, uid, ok := parseActorUID(m.App(), 0); ok {
			return fmt.Sprintf("本人场景 actor=%s uid=%d\n", actor, uid)
		}
		return "进场景/传送: 没有 actor/uid 配对\n"

	case opBattleInfo, opBattleFinish:
		units := battleUnits(m.App())
		var b strings.Builder
		fmt.Fprintf(&b, "战斗单位: %d\n", len(units))
		for _, u := range units {
			side := u.Side
			if side == "" {
				side = "unknown"
			}
			name := u.Name
			if name == "" {
				name = debugPetName(u.Conf, u.Base, nameByConf)
			}
			if name == "" {
				name = "未知"
			}
			nature := u.NatureNM
			if nature == "" {
				nature = "-"
			}
			fmt.Fprintf(&b, "  [%s] %s lv%d conf=%d base=%d nature=%s 身高=%dcm 体重=%dg 声音=%d 血脉=%d 异色=%v\n",
				side, name, u.Level, u.Conf, u.Base, nature, u.HeightCM, u.WeightG, u.Voice, u.Blood, u.Shiny)
		}
		if len(units) == 0 {
			b.WriteString("  (没有完整 PetData)\n")
		}
		return b.String()

	case opBattleTeams:
		units := battleTeams(m.App())
		var b strings.Builder
		fmt.Fprintf(&b, "进战队伍: %d 只\n", len(units))
		for _, u := range units {
			if u.Side != "enemy" {
				continue
			}
			name := u.Name
			if name == "" {
				name = debugPetName(u.Conf, u.Base, nameByConf)
			}
			nature := u.NatureNM
			if nature == "" {
				nature = "-"
			}
			fmt.Fprintf(&b, "  [enemy] %s lv%d conf=%d base=%d nature=%s 身高=%dcm 体重=%dg 声音=%d 血脉=%d 异色=%v\n",
				name, u.Level, u.Conf, u.Base, nature, u.HeightCM, u.WeightG, u.Voice, u.Blood, u.Shiny)
		}
		return b.String()

	case opBattleSwitch:
		units := battleSwitchUnits(m.App(), ownerUID)
		if len(units) == 0 {
			return ""
		}
		var b strings.Builder
		for _, u := range units {
			name := u.Name
			if name == "" {
				name = debugPetName(u.Conf, u.Base, nameByConf)
			}
			fmt.Fprintf(&b, "对面上场: %s conf=%d base=%d 性格=%s 声音=%d 血脉=%d 异色=%v\n",
				name, u.Conf, u.Base, u.NatureNM, u.Voice, u.Blood, u.Shiny)
		}
		return b.String()

	case opSceneActs:
		spawns, catchID := sceneActs(m.App())
		if len(spawns) == 0 && catchID == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "场景 actor=%s\n", sceneActor(m.App()))
		for _, sp := range spawns {
			name := sp.Name
			if name == "" {
				name = debugPetName(sp.Conf, sp.Base, nameByConf)
			}
			if name == "" {
				name = "-"
			}
			fmt.Fprintf(&b, "  act%d %s conf=%d base=%d 身高=%dcm 体重=%dg gid=%s",
				sp.ActNo, name, sp.Conf, sp.Base, sp.HeightCM, sp.WeightG, sp.GID)
			if sp.RealName != "" {
				fmt.Fprintf(&b, " real=%s", sp.RealName)
			}
			b.WriteString("\n")
		}
		if catchID != 0 {
			fmt.Fprintf(&b, "  捕获 gid=%d\n", catchID)
		}
		return b.String()

	case 0x1305, 0x1306, 0x1313, 0x1314, 0x1322, 0x13f3, 0x130b, 0x130c, 0x1982, 0x1983:
		return fmt.Sprintf("战斗流程消息,应用体 %d 字节\n", len(m.App()))
	}
	return ""
}

// debugPetName 用配置名表(pet_ranges.txt)查名字。
func debugPetName(conf, base uint32, nameByConf func(uint32) string) string {
	if nameByConf != nil {
		return nameByConf(conf)
	}
	return ""
}
