package main

import (
	_ "embed"
	"strconv"
	"strings"
)

// pet_ranges.txt 是图鉴资料,构建时嵌进 exe。
//
// 老格式只有身高/体重(来自 wiki);新格式(由 data-tools/scrape_pets.sh 生成)在
// 每个精灵下面多几行:
//
//	编号:3004        # 游戏配置 id = 抓包里的 base_conf,判断精灵以它为准
//	名称 迪莫
//	图鉴号:1
//	体重范围:5.500 - 7.000 kg
//	身高范围:0.54 - 0.78 m
//	六围:120/80/80/105/105/92        # 生命 物攻 魔攻 物防 魔防 速度
//	等级技能:1:猛烈撞击 | 7:魔法增效
//	技能石技能:气泡 | 天洪
//	血脉技能:普通:星星撞击 | 草:花香
//
// 解析时两种格式都能读:没有后几行的条目只是没有六围/技能。
// 玩家可以给精灵改名,所以查询优先用「编号」,没有编号才退回按名字(老数据)。
//
//go:embed pet_ranges.txt
var petRangesRaw string

// petSkill 是一条等级技能(Level 为学会的等级)。
type petSkill struct {
	Level int
	Name  string
}

type petRange struct {
	// name 是配置里的精灵种类名(玩家给精灵改的名字不在这里)。
	name string

	wLow, wHigh float64 // kg
	hLow, hHigh float64 // m

	// 六围种族值,顺序:生命 物攻 魔攻 物防 魔防 速度。
	hasRace bool
	race    [6]int

	levelSkills   []petSkill
	machineSkills []string
	bloodSkills   map[string]string // 血脉中文名 -> 血脉技能名
}

// raceLabels 是六围的显示名字,顺序与 petRange.race 一致。
var raceLabels = [6]string{"生命", "物攻", "魔攻", "物防", "魔防", "速度"}

// bloodNames 血脉 id → 中文名(1-24),来自 pet_ranges.txt 的 `# 血脉名:` 行。
var bloodNames = map[uint32]string{}

// highlightSkills 需要标绿的技能名,来自 pet_ranges.txt 的 `# 标绿技能:` 行。
var highlightSkills = map[string]bool{}

// petNameByConf 是 pet_info 名称表(250xxx → 名称),来自 pet_ranges.txt 的 `# 名称表` 行。
var petNameByConf = map[uint32]string{}

// 伪装(龙棋士)的配置号,来自 pet_ranges.txt 的 `# 伪装配置:` 行。
var (
	dragonConf uint32
	dragonBase uint32
)

// nameByConf 按抓包里的配置号查精灵名:
// 250xxx 直接查名称表;300xxx 先 -50000 再查(与 pet_info 的对应关系)。
func nameByConf(conf uint32) string {
	if conf == 0 {
		return ""
	}
	if n, ok := petNameByConf[conf]; ok {
		return n
	}
	if conf >= 300000 && conf < 400000 {
		if n, ok := petNameByConf[conf-50000]; ok {
			return n
		}
	}
	return ""
}

var (
	// petRanges 按名称索引(老文件没有编号时的兜底;同名只保留第一条)。
	petRanges = map[string]petRange{}
	// petRangesByID 按游戏配置 id(base_conf)索引 —— 玩家可以给精灵改名,id 不会变,
	// 所以判断精灵种类一律以它为准。
	petRangesByID = map[uint32]petRange{}
	// petRangesByName 保留同名条目的全部形态(按名字兜底时用尺寸挑最合适的一份)。
	petRangesByName = map[string][]petRange{}
)

func parsePetRanges() { parsePetRangesText(petRangesRaw) }

// parsePetRangesText 解析资料文本(单独抽出来方便测试)。
// parsePetRangesText 解析资料文本(单独抽出来方便测试)。
func parsePetRangesText(text string) {
	petRanges = map[string]petRange{}
	petRangesByID = map[uint32]petRange{}
	petRangesByName = map[string][]petRange{}
	// 下面三份也从 pet_ranges.txt 来,代码里不再写死精灵/血脉/技能数据。
	bloodNames = map[uint32]string{}
	highlightSkills = map[string]bool{}
	petNameByConf = map[uint32]string{}
	dragonConf, dragonBase = 0, 0

	var name string
	var id uint32
	var cur petRange
	var pendingID uint32

	commit := func() {
		if name == "" {
			name, id, cur = "", 0, petRange{}
			return
		}
		if id != 0 {
			petRangesByID[id] = cur
		}
		if _, ok := petRanges[name]; !ok {
			petRanges[name] = cur
		}
		petRangesByName[name] = append(petRangesByName[name], cur)
		name, id, cur = "", 0, petRange{}
	}

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			commit()
			continue
		}
		switch {
		case strings.HasPrefix(line, "编号:"):
			if v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "编号:")), 10, 32); err == nil {
				pendingID = uint32(v)
			}
		case strings.HasPrefix(line, "名称 "):
			commit()
			name = strings.TrimSpace(strings.TrimPrefix(line, "名称 "))
			cur.name = name
			id = pendingID
			pendingID = 0
		case strings.HasPrefix(line, "# 伪装配置:"):
			for _, item := range strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "# 伪装配置:"))) {
				kv := strings.SplitN(item, "=", 2)
				if len(kv) != 2 {
					continue
				}
				v, err := strconv.ParseUint(strings.TrimSpace(kv[1]), 10, 32)
				if err != nil {
					continue
				}
				switch strings.TrimSpace(kv[0]) {
				case "conf":
					dragonConf = uint32(v)
				case "base":
					dragonBase = uint32(v)
				}
			}
		case strings.HasPrefix(line, "# 血脉名:"):
			for _, item := range splitList(strings.TrimSpace(strings.TrimPrefix(line, "# 血脉名:"))) {
				i := strings.Index(item, "=")
				if i <= 0 {
					continue
				}
				id, err := strconv.ParseUint(strings.TrimSpace(item[:i]), 10, 32)
				nm := strings.TrimSpace(item[i+1:])
				if err == nil && nm != "" {
					bloodNames[uint32(id)] = nm
				}
			}
		case strings.HasPrefix(line, "# 标绿技能:"):
			for _, nm := range splitList(strings.TrimSpace(strings.TrimPrefix(line, "# 标绿技能:"))) {
				highlightSkills[nm] = true
			}
		case strings.HasPrefix(line, "# 名称表 "):
			item := strings.TrimSpace(strings.TrimPrefix(line, "# 名称表 "))
			i := strings.Index(item, "=")
			if i > 0 {
				id, err := strconv.ParseUint(strings.TrimSpace(item[:i]), 10, 32)
				nm := strings.TrimSpace(item[i+1:])
				if err == nil && nm != "" {
					petNameByConf[uint32(id)] = nm
				}
			}
		case name == "":
			// 头部注释等不属于任何精灵的行
		case strings.HasPrefix(line, "体重范围:"):
			if lo, hi, ok := parseRange(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "体重范围:")), "kg")); ok {
				cur.wLow, cur.wHigh = lo, hi
			}
		case strings.HasPrefix(line, "身高范围:"):
			if lo, hi, ok := parseRange(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "身高范围:")), "m")); ok {
				cur.hLow, cur.hHigh = lo, hi
			}
		case strings.HasPrefix(line, "六围:"):
			if v, ok := parseRace(strings.TrimSpace(strings.TrimPrefix(line, "六围:"))); ok {
				cur.race, cur.hasRace = v, true
			}
		case strings.HasPrefix(line, "等级技能:"):
			cur.levelSkills = parseLevelSkills(strings.TrimSpace(strings.TrimPrefix(line, "等级技能:")))
		case strings.HasPrefix(line, "技能石技能:"):
			cur.machineSkills = splitList(strings.TrimSpace(strings.TrimPrefix(line, "技能石技能:")))
		case strings.HasPrefix(line, "血脉技能:"):
			cur.bloodSkills = parseBloodSkills(strings.TrimSpace(strings.TrimPrefix(line, "血脉技能:")))
		}
	}
	commit()
}

// parseRange 解析 "5.500 - 7.000"。
func parseRange(s string) (float64, float64, bool) {
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	lo, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	hi, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if err1 != nil || err2 != nil || hi <= lo {
		return 0, 0, false
	}
	return lo, hi, true
}

// parseRace 解析 "120/80/80/105/105/92"(生命 物攻 魔攻 物防 魔防 速度)。
func parseRace(s string) ([6]int, bool) {
	var out [6]int
	parts := strings.Split(s, "/")
	if len(parts) != 6 {
		return out, false
	}
	for i, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || v < 0 {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

// splitList 解析「a | b | c」。
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, "|") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseLevelSkills 解析「1:猛烈撞击 | 7:魔法增效」。
func parseLevelSkills(s string) []petSkill {
	var out []petSkill
	for _, item := range splitList(s) {
		i := strings.Index(item, ":")
		if i <= 0 {
			continue
		}
		lv, err := strconv.Atoi(strings.TrimSpace(item[:i]))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(item[i+1:])
		if name == "" {
			continue
		}
		out = append(out, petSkill{Level: lv, Name: name})
	}
	return out
}

// parseBloodSkills 解析「普通:星星撞击 | 草:花香」。
func parseBloodSkills(s string) map[string]string {
	out := map[string]string{}
	for _, item := range splitList(s) {
		i := strings.Index(item, ":")
		if i <= 0 {
			continue
		}
		blood := strings.TrimSpace(item[:i])
		skill := strings.TrimSpace(item[i+1:])
		if blood != "" && skill != "" {
			out[blood] = skill
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// lookupRow 找一条记录的精灵资料:优先用配置 id(base_conf),
// 玩家给精灵改名也不会影响;没有 id 的老数据才退回按名字查。
func lookupRow(r row) (petRange, bool) {
	// 伪装(龙棋士)阶段 Base 是 9006 那份假数据,不能按 id 查;
	// 按真实名字 + 实测身高体重挑同名形态里最合适的一份。
	if r.Dragon {
		return lookupRangeBySize(r.Name, r.HeightCM, r.WeightG)
	}
	if r.Base != 0 {
		if pg, ok := petRangesByID[r.Base]; ok {
			return pg, true
		}
	}
	return lookupRange(r.Name)
}

// lookupRangeBySize 在「同名多形态」里挑一份:优先两边都落在范围内,
// 其次挑离实测值最近的一份,避免拿到别的形态的范围算出 100% 这种假百分比。
func lookupRangeBySize(name string, heightCM, weightG uint32) (petRange, bool) {
	cands := petRangesByName[name]
	if len(cands) == 0 {
		// 名字带括号时退回原名(与 lookupRange 的规则一致)
		for _, cut := range []string{"(", "（"} {
			if i := strings.Index(name, cut); i > 0 {
				if c := petRangesByName[strings.TrimSpace(name[:i])]; len(c) > 0 {
					cands = c
					break
				}
			}
		}
	}
	if len(cands) == 0 {
		return petRange{}, false
	}
	if len(cands) == 1 {
		return cands[0], true
	}

	h := float64(heightCM) / 100
	w := float64(weightG) / 1000
	best := cands[0]
	bestScore := 1e18
	for _, c := range cands {
		if c.hHigh <= c.hLow || c.wHigh <= c.wLow {
			continue
		}
		score := 0.0
		if h < c.hLow {
			score += (c.hLow - h) / (c.hHigh - c.hLow)
		} else if h > c.hHigh {
			score += (h - c.hHigh) / (c.hHigh - c.hLow)
		}
		if w < c.wLow {
			score += (c.wLow - w) / (c.wHigh - c.wLow)
		} else if w > c.wHigh {
			score += (w - c.wHigh) / (c.wHigh - c.wLow)
		}
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	return best, true
}

// lookupRange 按名字找资料;名字带形态时(如「护主犬(看守麦田的样子)」)退回去掉括号的部分。
func lookupRange(name string) (petRange, bool) {
	if r, ok := petRanges[name]; ok {
		return r, true
	}
	if i := strings.Index(name, "("); i > 0 {
		if r, ok := petRanges[strings.TrimSpace(name[:i])]; ok {
			return r, true
		}
	}
	if i := strings.Index(name, "（"); i > 0 {
		if r, ok := petRanges[strings.TrimSpace(name[:i])]; ok {
			return r, true
		}
	}
	return petRange{}, false
}

// bloodSkill 返回该血脉对应的血脉技能和显示用的血脉名。
// 首领/巨兽/黑魔法/异核/污染/奇异(19-24)在游戏配置里沿用「普通」那条血脉技能。
func (r petRange) bloodSkill(blood uint32) (skill, label string) {
	if blood == 0 || len(r.bloodSkills) == 0 {
		return "", ""
	}
	label = bloodName(blood)
	if label == "" {
		return "", ""
	}
	if s, ok := r.bloodSkills[label]; ok {
		return s, label
	}
	// 19-24 号特殊血脉在游戏配置里沿用「普通」(1 号)那条技能。
	if s, ok := r.bloodSkills[bloodName(1)]; ok {
		return s, label
	}
	return "", ""
}

// atEdge 判断 v 是否落在 [lo,hi] 两端 ratio 比例的区间里(ratio=0.02/0.04/0.05)。
func atEdge(v, lo, hi, ratio float64) bool {
	if hi <= lo {
		return false
	}
	edge := (hi - lo) * ratio
	return v <= lo+edge || v >= hi-edge
}
