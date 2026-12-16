package sniff

import (
	"fmt"
	"sort"
	"time"

	"rocomsniff/internal/nature"
	"rocomsniff/internal/pbwire"
)

// 大世界事件(龙棋士)字段考古
//
// 真实流量(2026-11-06 05:15)里一次完整流程:
//
//	0x0414 ZONE_SCENE_PLAY_ACTS_NOTIFY  act#390  场景里生成两只:我方 迪莫(conf 3004002/base 5025)、
//	                                             敌方 龙棋士(配置号见 pet_ranges.txt 的伪装配置)
//	0x1305 (c2s)                                   发起战斗
//	0x13f3                                         战斗场景
//	0x131a                                         战斗详情:**带名字字符串**,每方一个 msg:
//	                                               #21=conf #22=base #23=名字 #91=等级 #77=归属 uid
//	0x1324                                         战斗位次/地图
//	0x1313 (c2s)                                   出手(捕捉也走这个)
//	0x0414 act#392                                 战斗后生成可捕捉的野生精灵(conf 300510/base 3542 = 未完虫)
//	0x0414 act#213                                 **捕获成功**:#1=新宠物 gid
//	0x0243 ZONE_GOODS_REWARD_NOTIFY                奖励
//	0x132c ZONE_BATTLE_FINISH_NOTIFY               战斗结束(含双方单位)
//
// 这里的解析只做“认出实体 + 名字 + 等级 + 捕获 gid”,其余原始字段原样带给界面。

// WorldUnit 是 0x131a / 0x132c 里的一个战斗单位。
type WorldUnit struct {
	GID   uint64 `json:"gid,omitempty"` // #1 实例 gid(对手/场景单位可能为 0)
	Name  string `json:"name,omitempty"`
	Conf  uint32 `json:"conf,omitempty"`
	Base  uint32 `json:"base,omitempty"`
	Level uint32 `json:"level,omitempty"`
	Owner uint32 `json:"owner,omitempty"`
	// Side 是相对本机账号的阵营:0x131a 里 #44 > #3 是自己、#44 > #8 是对方。
	// 空串表示协议里没找到阵营标记(老数据/异常结构)。
	Side string `json:"side,omitempty"`
	// Shiny 是异色标记(完整 PetData 的 #45=1)。普通/其他形态是 0 或 8/9。
	Shiny     bool   `json:"shiny,omitempty"`
	Nature    uint32 `json:"nature,omitempty"` // #7
	Blood     uint32 `json:"blood,omitempty"`  // #47 血脉 id(1-24)
	NatureNM  string `json:"natureName,omitempty"`
	NaturePos string `json:"naturePos,omitempty"` // 增益维度(魔攻/物攻…)
	NatureNeg string `json:"natureNeg,omitempty"` // 减益维度
	HeightCM  uint32 `json:"heightCm,omitempty"`  // #26
	WeightG   uint32 `json:"weightG,omitempty"`   // #27
	Voice     int64  `json:"voice,omitempty"`     // #93(int64,可能是负值)
	// MaxHP/CurHP 来自摘要节点的 #6 数组(battle_attr):[1]=血量上限,[25]=当前血量。
	MaxHP uint32 `json:"maxHp,omitempty"`
	CurHP uint32 `json:"curHp,omitempty"`
}

// WorldSpawn 是 0x0414 里“生成一个可交互实体”的记录。
type WorldSpawn struct {
	GID  string `json:"gid,omitempty"`
	Conf uint32 `json:"conf,omitempty"`
	Base uint32 `json:"base,omitempty"`
	Name string `json:"name,omitempty"` // 由同一场战斗里 0x131a 的 #23 反填
	// 场景生成时就已经带了身高/体重(#5=cm,#6=g),所以精灵一出现就能显示,不用等开打
	HeightCM uint32 `json:"heightCm,omitempty"`
	WeightG  uint32 `json:"weightG,omitempty"`
	ActNo    int    `json:"actNo,omitempty"`
	// RealConf 是动作 #6 里的「真实/基础配置号」。
	// 对龙棋士(伪装)来说,它就是击破后露出的精灵(250xxx pet_info id)。
	RealConf uint32 `json:"realConf,omitempty"`
	// RealName 由 RealConf 查表得到,例如龙棋士动作 #6=250474 → 花怨鳗。
	RealName string `json:"realName,omitempty"`
}

// WorldEvent 是界面上「大世界」页签的一条记录。
type WorldEvent struct {
	Time time.Time `json:"time"`
	// Actor 是 0x0414 顶层的 #3/#2(场景里的动作发起者):自己的消息是一个固定 id,
	// 别人(附近玩家)的动作是另一个 id,用来区分「谁面前的精灵」。
	Session string       `json:"session,omitempty"` // 这条事件所属的 TCP 会话(多账号时用它区分账号)
	Actor   string       `json:"actor,omitempty"`
	MsgID   uint64       `json:"id"`
	Opcode  uint16       `json:"opcode"`
	Kind    string       `json:"kind"`          // battle / spawn / catch / finish
	PVP     bool         `json:"pvp,omitempty"` // 0x1316 顶层 #1=22 表示 PVP
	Units   []WorldUnit  `json:"units,omitempty"`
	Spawns  []WorldSpawn `json:"spawns,omitempty"`
	CatchID uint64       `json:"catchGid,omitempty"`
	Note    string       `json:"note,omitempty"`
}

// WorldResult 是 /api/world 的返回。
type WorldResult struct {
	Events []WorldEvent `json:"events"`
	// OwnerUID 是最近一次登录的玩家 uid,用来过滤掉附近其他玩家的战斗
	OwnerUID uint32 `json:"ownerUid,omitempty"`
	// OwnerActor 是本人进场景/传送时由服务器下发的场景 actor id,
	// 用来判断 0x0414 场景动作是不是自己发起的(比事后从战斗里反推更早、更稳)。
	OwnerActor string `json:"ownerActor,omitempty"`
	// Spectating 表示最近一次进战(0x1316)不是自己的战斗(观战别人的对局)。
	// SpectateKnown 表示窗口里确实看到了 0x1316,值才可信。
	Spectating    bool `json:"spectating,omitempty"`
	SpectateKnown bool `json:"-"`
	// 关键实体的配置 id:龙棋士 = conf 1646 / base 9006(真实流量标定)
	DragonConf uint32 `json:"dragonConf"`
	DragonBase uint32 `json:"dragonBase"`
	Count      int    `json:"count"`
}

const (
	opBattleInfo   = 0x131a // 战斗详情(带名字)
	opBattleTeams  = 0x1316 // 进战时双方队伍完整 PetData(比 0x131a 早)
	opBattleSwitch = 0x1324 // 换人/上场:对面 #45 里带完整 PetData(比 0x131a 早)
	opBattleFinish = 0x132c // 战斗结束
	opSceneActs    = 0x0414 // AOI 场景动作
	// 进场景/传送回包里有「场景 actor + 本人 uid」的配对,用来直接确定本人 actor。
	OpEnterSceneRsp  = 0x0152
	OpTeleportNotify = 0x015c
)

// WorldView 扫描最近的消息,提炼大世界事件(龙棋士出现 / 战斗 / 捕获)。
func (c *Collector) WorldView(limit int) WorldResult {
	if limit <= 0 {
		limit = 300
	}
	res := WorldResult{DragonConf: c.dragonConf, DragonBase: c.dragonBase, OwnerUID: c.UID(), OwnerActor: c.SelfActor()}
	msgs := c.recentMsgs(limit)
	// recentMsgs 是从新到旧,反过来按时间顺序处理
	for i, j := 0, len(msgs)-1; i < j; i, j = i+1, j-1 {
		msgs[i], msgs[j] = msgs[j], msgs[i]
	}
	// 第一遍:先从战斗详情里收集 conf → 名字(给场景实体反填名字用)
	names := map[uint32]string{}
	for _, m := range msgs {
		if m.Dir != "s2c" || (m.Opcode != opBattleInfo && m.Opcode != opBattleFinish && m.Opcode != opBattleTeams && m.Opcode != opBattleSwitch) {
			continue
		}
		units := battleUnits(m.App())
		if m.Opcode == opBattleTeams {
			units = battleTeams(m.App())
		} else if m.Opcode == opBattleSwitch {
			units = battleSwitchUnits(m.App(), c.UID())
		}
		for _, u := range c.fillUnitNames(units) {
			if u.Conf != 0 && u.Name != "" {
				names[u.Conf] = u.Name
			}
		}
	}
	// 第二遍:生成事件
	for _, m := range msgs {
		if m.Dir != "s2c" {
			continue
		}
		switch m.Opcode {
		case opBattleSwitch:
			units := c.fillUnitNames(battleSwitchUnits(m.App(), c.UID()))
			if len(units) == 0 {
				continue
			}
			res.Events = append(res.Events, WorldEvent{
				Time: m.Time, Session: m.Session, MsgID: m.ID, Opcode: m.Opcode, Kind: "battle", Units: units,
			})
		case opBattleTeams:
			units := c.fillUnitNames(battleTeams(m.App()))
			if len(units) == 0 {
				continue
			}
			if uids := c.UIDs(); len(uids) > 0 {
				found, mine := false, false
				for _, uid := range uids {
					f, me := battlePlayers(m.App(), uid)
					if f {
						found = true
						if me {
							mine = true
							break
						}
					}
				}
				if found {
					res.SpectateKnown = true
					res.Spectating = !mine
				}
			}
			res.Events = append(res.Events, WorldEvent{
				Time: m.Time, Session: m.Session, MsgID: m.ID, Opcode: m.Opcode, Kind: "battle",
				PVP: battleIsPVP(m.App()), Units: units,
			})
		case opBattleInfo, opBattleFinish:
			units := c.fillUnitNames(battleUnits(m.App()))
			if len(units) == 0 {
				continue
			}
			kind := "battle"
			if m.Opcode == opBattleFinish {
				kind = "finish"
			}
			res.Events = append(res.Events, WorldEvent{
				Time: m.Time, Session: m.Session, Actor: sceneActor(m.App()), MsgID: m.ID, Opcode: m.Opcode, Kind: kind, Units: units,
			})
		case opSceneActs:
			spawns, catchID := sceneActs(m.App())
			if len(spawns) == 0 && catchID == 0 {
				continue
			}
			for i := range spawns {
				if n := names[spawns[i].Conf]; n != "" {
					spawns[i].Name = n
				} else if n := c.confName(spawns[i].Conf); n != "" {
					spawns[i].Name = n
				}
				// #6 是「真实/基础配置」;只有龙棋士这种伪装才把它当击破后露出的精灵。
				// 注意:不能像上面那样 continue,否则名字从缓存命中时会漏掉 RealName。
				if spawns[i].RealConf != 0 && (spawns[i].Conf == res.DragonConf || spawns[i].Base == res.DragonBase) {
					spawns[i].RealName = c.confName(spawns[i].RealConf)
				}
			}
			ev := WorldEvent{Time: m.Time, Session: m.Session, Actor: sceneActor(m.App()), MsgID: m.ID, Opcode: m.Opcode, Kind: "spawn", Spawns: spawns}
			if catchID != 0 {
				ev.Kind = "catch"
				ev.CatchID = catchID
			}
			res.Events = append(res.Events, ev)
		}
	}
	sort.SliceStable(res.Events, func(i, j int) bool { return res.Events[i].Time.After(res.Events[j].Time) })
	res.Count = len(res.Events)
	return res
}

// battleIsPVP 判断 0x1316 是不是 PVP:顶层 #1=22 是 PVP,#1=1 是野怪/PVE。
func battleIsPVP(body []byte) bool {
	r := pbwire.Decode(body, false)
	for _, f := range r.Fields {
		if f.Num == 1 && f.Kind == "varint" {
			return f.U == 22
		}
	}
	return false
}

// switchOwnerUID 取 0x1324 #45 里的归属玩家 uid(#45 > #1)。
//
// 0x1324 是「换人」广播:同一包里可能有自己上场和对面上场两份 #45。
// 早期版本把 #45 一律当成对面,导致我方精灵被列进对手列表、当前精灵标错。
func switchOwnerUID(fs []pbwire.Node) uint32 {
	for _, f := range fs {
		if f.Num == 1 && f.Kind == "varint" {
			return uint32(f.U)
		}
	}
	return 0
}

// battlePlayers 在 0x1316 里找「玩家块」(#1=账号 uid、#2=玩家名),
// 用来判断这场战斗是不是自己的(观战时只有别人的玩家块)。
func battlePlayers(body []byte, uid uint32) (found, mine bool) {
	r := pbwire.Decode(body, false)
	var visit func(ns []pbwire.Node)
	visit = func(ns []pbwire.Node) {
		for _, n := range ns {
			if n.Kind == "msg" && len(n.Children) > 0 {
				var id uint64
				hasName := false
				for _, f := range n.Children {
					if f.Num == 1 && f.Kind == "varint" {
						id = f.U
					}
					if f.Num == 2 && f.Kind == "str" && f.Value != "" {
						hasName = true
					}
				}
				if id != 0 && hasName {
					found = true
					if uint32(id) == uid {
						mine = true
					}
				}
			}
			if len(n.Children) > 0 {
				visit(n.Children)
			}
		}
	}
	visit(r.Fields)
	return found, mine
}

// battleSwitchUnits 从 0x1324 换人包里的 #45 挑出完整单位,并按 uid 判断阵营。
// ownerUID 是本机账号 uid:0x1324 里可能同时有「自己上场」和「对面上场」。
func battleSwitchUnits(body []byte, ownerUID uint32) []WorldUnit {
	r := pbwire.Decode(body, false)
	var out []WorldUnit
	seen := map[string]bool{}
	var walk func(ns []pbwire.Node, side string)
	walk = func(ns []pbwire.Node, side string) {
		for _, n := range ns {
			if len(n.Children) == 0 {
				continue
			}
			if u, ok := petUnitOf(n.Children); ok {
				u.Side = side
				key := fmt.Sprintf("%s/%d/%d/%d/%d/%d/%d", side, u.Conf, u.Base, u.Level, u.Nature, u.HeightCM, u.WeightG)
				if !seen[key] {
					seen[key] = true
					out = append(out, u)
				}
			}
			walk(n.Children, side)
		}
	}
	var visit func(ns []pbwire.Node)
	visit = func(ns []pbwire.Node) {
		for _, n := range ns {
			// #45 是常见的「换人」;异色/捕获类的 0x1324 会把完整单位放在 #59。
			if (n.Num == 45 || n.Num == 59) && n.Kind == "msg" && len(n.Children) > 0 {
				side := "enemy"
				if n.Num == 45 && ownerUID != 0 && switchOwnerUID(n.Children) == ownerUID {
					side = "self"
				}
				walk(n.Children, side)
			}
			if len(n.Children) > 0 {
				visit(n.Children)
			}
		}
	}
	visit(r.Fields)
	return out
}

// battleTeams 从 0x1316 里挑出双方队伍单位。
//
// 实测结构(1v1 与双人组队):
//
//	#6 > #5 > ...   自己的队伍(双人组队时可能出现两个 #5:我和队友,都算我方)
//	#6 > #6 > ...   对面(当前上场)
//	#6 > #20 > ...  「位置」用的重复副本,可能同时包含我方和对面
//
// 早期版本把 #20 一律当成对面,双人组队时队友的精灵(例如兽花蕾)会被当成敌人,
// 卡片会先闪一帧队友。现在 #20 按 gid 归并到已知阵营,认不出来才退回 enemy。
func battleTeams(body []byte) []WorldUnit {
	r := pbwire.Decode(body, false)
	var out []WorldUnit
	seen := map[string]bool{}
	gidSide := map[uint64]string{}

	addUnit := func(u WorldUnit, side string) {
		u.Side = side
		key := fmt.Sprintf("%s/%d/%d/%d/%d/%d/%d", side, u.Conf, u.Base, u.Level, u.Nature, u.HeightCM, u.WeightG)
		if seen[key] {
			return
		}
		seen[key] = true
		if u.GID != 0 {
			gidSide[u.GID] = side
		}
		out = append(out, u)
	}

	var collect func(ns []pbwire.Node, side string)
	collect = func(ns []pbwire.Node, side string) {
		for _, n := range ns {
			if len(n.Children) == 0 {
				continue
			}
			// 条目节点:下面有 #1 摘要(带血量数组)和 #2 完整 PetData。
			if maxHP, curHP, ok := entryHP(n.Children); ok {
				for _, c := range n.Children {
					if c.Num != 2 {
						continue
					}
					if u, ok2 := petUnitOf(c.Children); ok2 {
						u.MaxHP, u.CurHP = maxHP, curHP
						addUnit(u, side)
					}
				}
			}
			if u, ok := petUnitOf(n.Children); ok {
				addUnit(u, side)
			}
			collect(n.Children, side)
		}
	}

	// 第一遍:只认 #5(我方)/#6(对面)
	for _, top := range r.Fields {
		if top.Num != 6 || top.Kind != "msg" {
			continue
		}
		for _, sideNode := range top.Children {
			switch sideNode.Num {
			case 5:
				collect(sideNode.Children, "self")
			case 6:
				collect(sideNode.Children, "enemy")
			}
		}
	}

	// 第二遍:#20 的重复副本按 gid 归到已知阵营
	for _, top := range r.Fields {
		if top.Num != 6 || top.Kind != "msg" {
			continue
		}
		for _, sideNode := range top.Children {
			if sideNode.Num != 20 {
				continue
			}
			var walk func(ns []pbwire.Node)
			walk = func(ns []pbwire.Node) {
				for _, n := range ns {
					if len(n.Children) == 0 {
						continue
					}
					if u, ok := petUnitOf(n.Children); ok {
						side := "enemy"
						if u.GID != 0 {
							if known, ok := gidSide[u.GID]; ok {
								side = known
							}
						}
						addUnit(u, side)
					}
					walk(n.Children)
				}
			}
			walk(sideNode.Children)
		}
	}
	return out
}

// battleUnits 从 0x131a / 0x132c 里挑出战斗单位。
//
// 0x131a 里同一只精灵会出现两份:一份是带名字的摘要(#21=conf/#22=base/#23=名字/#91=等级),
// 另一份是完整的 PetData(和 0x1346 宠物列表同构):#2=conf、#3=名字、#7=性格、#10=等级、
// #15=base_conf、#26=身高(cm)、#27=体重(g)、#93=声音(有符号)。后者才是我们要的。
func battleUnits(body []byte) []WorldUnit {
	r := pbwire.Decode(body, false)
	var out []WorldUnit
	seen := map[string]bool{}
	var walk func(ns []pbwire.Node, side string, parent int)
	walk = func(ns []pbwire.Node, side string, parent int) {
		for _, n := range ns {
			if len(n.Children) == 0 {
				continue
			}
			childSide := side
			// #44 是「这一侧的容器」:它下面的 #3 是自己、#8 是对方。
			// 再往里的 #3/#8 只是普通字段,不能覆盖已经定下来的阵营。
			if parent == 44 {
				switch n.Num {
				case 3:
					childSide = "self"
				case 8:
					childSide = "enemy"
				}
			}
			// 条目节点:下面有 #1 摘要(带血量数组)和 #2 完整 PetData。
			if maxHP, curHP, ok := entryHP(n.Children); ok {
				for _, c := range n.Children {
					if c.Num != 2 {
						continue
					}
					if u, ok2 := petUnitOf(c.Children); ok2 {
						u.Side = childSide
						u.MaxHP, u.CurHP = maxHP, curHP
						key := fmt.Sprintf("%s/%d/%d/%d/%d/%d/%d", u.Side, u.Conf, u.Base, u.Level, u.Nature, u.HeightCM, u.WeightG)
						if !seen[key] {
							seen[key] = true
							out = append(out, u)
						}
					}
				}
			}
			if u, ok := petUnitOf(n.Children); ok {
				u.Side = childSide
				key := fmt.Sprintf("%s/%d/%d/%d/%d/%d/%d", u.Side, u.Conf, u.Base, u.Level, u.Nature, u.HeightCM, u.WeightG)
				if !seen[key] {
					seen[key] = true
					out = append(out, u)
				}
			}
			walk(n.Children, childSide, n.Num)
		}
	}
	walk(r.Fields, "", 0)
	return out
}

// entryHP 从「一只精灵的条目」里读血量:条目下有 #1(摘要)和 #2(完整 PetData),
// 摘要节点的 #6 数组就是 battle_attr:[1] 是血量上限,[25] 是当前血量。
// (对照 RocoTactics 的 battle_attr[1]/[25])
func entryHP(children []pbwire.Node) (maxHP, curHP uint32, ok bool) {
	for _, c := range children {
		if c.Num != 1 || c.Kind != "msg" {
			continue
		}
		var arr []uint64
		entered := false
		for _, f := range c.Children {
			if f.Num == 6 && f.Kind == "varint" {
				arr = append(arr, f.U)
			}
			// #2 是「是否在场/位置」:#2=-1 是替补,#2=1 是在场。
			if f.Num == 2 && f.Kind == "varint" && int64(f.U) > 0 {
				entered = true
			}
		}
		if len(arr) < 26 || arr[1] == 0 {
			continue
		}
		m, cur := uint32(arr[1]), uint32(arr[25])
		// 替补/还没入场时当前血量可能是 0,按上限显示;在场的 0 就是真的没血了。
		if cur == 0 && !entered {
			cur = m
		}
		return m, cur, true
	}
	return 0, 0, false
}

// petUnitOf 判断一个 msg 节点是不是「完整 PetData」形态的战斗单位。
func petUnitOf(fs []pbwire.Node) (WorldUnit, bool) {
	var u WorldUnit
	var hasConf, hasWeight bool
	for _, f := range fs {
		switch f.Num {
		case 1:
			if f.Kind == "varint" {
				u.GID = f.U
			}
		case 2:
			if f.Kind == "varint" {
				u.Conf, hasConf = uint32(f.U), true
			}
		case 3:
			if f.Kind == "str" {
				u.Name = f.Value
			}
		case 7:
			u.Nature = uint32(f.U)
		case 10:
			u.Level = uint32(f.U)
		case 15:
			if f.Kind == "varint" {
				u.Base = uint32(f.U)
			}
		case 26:
			u.HeightCM = uint32(f.U)
		case 27:
			if f.Kind == "varint" {
				u.WeightG, hasWeight = uint32(f.U), true
			}
		case 45:
			if f.Kind == "varint" {
				u.Shiny = f.U == 1
			}
		case 47:
			u.Blood = uint32(f.U)
		case 93:
			u.Voice = int64(f.U)
		}
	}
	if !hasConf || !hasWeight || u.Level == 0 {
		return WorldUnit{}, false
	}
	if nat, ok := nature.Get(u.Nature); ok {
		u.NatureNM = nat.Name
		u.NaturePos = nature.AttrName(nat.Pos)
		u.NatureNeg = nature.AttrName(nat.Neg)
	}
	return u, true
}

// sceneActs 从 0x0414 里提取「生成的实体」和「捕获成功的宠物 gid」。
//
// 实体判据:嵌套 msg 同时有 #2(conf)与 #4(base),且 base 落在配置号区间(1000..99999)。
// 捕获判据:act 号 213 里的 #1(新宠物 gid)。
func sceneActs(body []byte) (spawns []WorldSpawn, catchID uint64) {
	r := pbwire.Decode(body, false)
	// 顶层 #1 是「动作容器」,真正的动作号是它下面的字段号(390=自己的宠物出现,
	// 392=野生可捕捉精灵生成,213=捕获成功…),所以 actNo 要从 #1 的子字段拿。
	for _, top := range r.Fields {
		if top.Num != 1 || top.Kind != "msg" {
			continue
		}
		for _, act := range top.Children {
			actNo := act.Num
			// #6 是动作级的「真实/基础配置号」:
			// 龙棋士伪装动作里 #6=250474,击破后露出的就是 300474 花怨鳗。
			realConf := uint32(0)
			for _, f := range act.Children {
				// 实测在 #390 > #2 > #6;有的版本可能把 #6 放在动作级,两种都认。
				if f.Num == 6 && f.Kind == "varint" {
					realConf = uint32(f.U)
				}
				if f.Num == 2 && f.Kind == "msg" {
					for _, g := range f.Children {
						if g.Num == 6 && g.Kind == "varint" {
							realConf = uint32(g.U)
						}
					}
				}
			}
			start := len(spawns)
			var walk func(ns []pbwire.Node)
			walk = func(ns []pbwire.Node) {
				for _, n := range ns {
					if n.Kind != "msg" {
						continue
					}
					if actNo == 213 {
						// 捕获 act:#213 { #1=场景实体(超大 uint64) #2 { #1=新宠物 gid #103=10 } }
						for _, f := range n.Children {
							if f.Kind == "msg" {
								for _, g := range f.Children {
									if g.Num == 1 && g.Kind == "varint" && g.U >= 1000 && g.U < 1<<32 {
										catchID = g.U
									}
								}
							}
						}
					}
					if sp, ok := spawnOf(n.Children); ok {
						sp.ActNo = actNo
						spawns = append(spawns, sp)
					}
					walk(n.Children)
				}
			}
			walk([]pbwire.Node{act})
			if realConf != 0 {
				for i := start; i < len(spawns); i++ {
					spawns[i].RealConf = realConf
				}
			}
		}
	}
	return spawns, catchID
}

// spawnOf 判断一个 msg 节点是不是「场景实体」。
func spawnOf(fs []pbwire.Node) (WorldSpawn, bool) {
	var sp WorldSpawn
	hasConf, hasBase := false, false
	for _, f := range fs {
		switch f.Num {
		case 1:
			if f.Kind == "varint" && f.UBig != "" {
				sp.GID = f.UBig
			}
		case 2:
			if f.Kind == "varint" {
				sp.Conf, hasConf = uint32(f.U), true
			}
		case 4:
			if f.Kind == "varint" {
				sp.Base, hasBase = uint32(f.U), true
			}
		case 5:
			sp.HeightCM = uint32(f.U)
		case 6:
			sp.WeightG = uint32(f.U)
		}
	}
	if !hasConf || !hasBase || sp.Conf < 100 || sp.Conf > 1<<25 || sp.Base < 1000 || sp.Base > 99999 {
		return WorldSpawn{}, false
	}
	return sp, true
}

// recentMsgs 取缓冲里最近的若干条原始消息(同包内直接读环形缓冲)。
func (c *Collector) recentMsgs(limit int) []*Msg {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Msg, 0, limit)
	for i := c.count - 1; i >= 0 && len(out) < limit; i-- {
		if m := c.buf[(c.head+i)%len(c.buf)]; m != nil {
			out = append(out, m)
		}
	}
	return out
}

// fillUnitNames 给没有名字的战斗单位补种类名(野生精灵在 0x131a 里 #3 是空 bytes)。
//
// 名字全部来自 pet_ranges.txt 的名称表(conf → 名称)。
func (c *Collector) fillUnitNames(units []WorldUnit) []WorldUnit {
	for i := range units {
		if units[i].Name != "" {
			continue
		}
		if n := c.confName(units[i].Conf); n != "" {
			units[i].Name = n
		}
	}
	return units
}

// sceneActor 取 0x0414 顶层 #3 里的 #2(动作发起者的场景 id)。
func sceneActor(body []byte) string {
	r := pbwire.Decode(body, false)
	for _, f := range r.Fields {
		if f.Num != 3 || f.Kind != "msg" {
			continue
		}
		for _, g := range f.Children {
			if g.Num == 2 && g.Kind == "varint" {
				if g.UBig != "" {
					return g.UBig
				}
				return fmt.Sprintf("%d", g.U)
			}
		}
	}
	return ""
}

// parseActorUID 从进场景(0x0152)/传送(0x015c)包里找「场景 actor + 本人 uid」。
//
// 真实样本(2026-11-08 13:43:07):
//
//	#11 > #12 > #1 { #2 = 8070510339198812160(场景 actor)  #3 = 123456(UID) }
//
// 模板里很多节点都有 #2/#3,这里只认 #2 是超大整数(场景 id)且 #3 是正常 uid 的配对;
// 如果给了 want(自己的 uid),优先返回匹配的那一对。
func parseActorUID(body []byte, want uint32) (actor string, uid uint32, ok bool) {
	r := pbwire.Decode(body, false)
	type pair struct {
		actor string
		uid   uint32
	}
	var pairs []pair
	var walk func(ns []pbwire.Node)
	walk = func(ns []pbwire.Node) {
		for _, n := range ns {
			if len(n.Children) == 0 {
				continue
			}
			var actor uint64
			var uid uint32
			hasActor, hasUID := false, false
			for _, f := range n.Children {
				if f.Kind != "varint" {
					continue
				}
				switch f.Num {
				case 2:
					actor, hasActor = f.U, true
				case 3:
					uid, hasUID = uint32(f.U), true
				}
			}
			if hasActor && hasUID && uid != 0 && uint64(uid) <= 1<<32-1 && actor > 1<<32 {
				pairs = append(pairs, pair{actor: fmt.Sprintf("%d", actor), uid: uid})
			}
			walk(n.Children)
		}
	}
	walk(r.Fields)
	for _, p := range pairs {
		if want != 0 && p.uid == want {
			return p.actor, p.uid, true
		}
	}
	if len(pairs) > 0 {
		return pairs[0].actor, pairs[0].uid, true
	}
	return "", 0, false
}
