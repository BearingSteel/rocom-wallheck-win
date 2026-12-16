package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// settings 是需要在「关闭重开」后保持的用户设置。
type settings struct {
	Ver       int    `json:"ver"`
	FontScale int    `json:"fontScale"` // 字体大小百分比:50/75/100/150/200/250
	Pos       string `json:"pos"`       // 窗口位置:top/bottom/left/right/center
	BgAlpha   int    `json:"bgAlpha"`   // 背景透明度 0..100(步进 10):0=不透明,100=全透明
	EdgePct   int    `json:"edgePct"`   // 声音/体型标色阈值:2 或 4(百分比)
	IdleHide  bool   `json:"idleHide"`  // 闲时(没有数据、显示缺省占位)隐藏窗口
}

// settingsVer 是当前设置文件版本(以后加字段时用它做一次性迁移)。
const settingsVer = 1

// fontPercents 是托盘菜单里可选的字体缩放档位。
var fontPercents = []int{50, 75, 100, 150, 200, 250}

// posOptions 是托盘菜单里的窗口位置(按 上/下/左/右/中 排列)。
var posOptions = []string{"top", "bottom", "left", "right", "center"}

// posName 是位置的中文名。
func posName(p string) string {
	switch p {
	case "top":
		return "上"
	case "bottom":
		return "下"
	case "left":
		return "左"
	case "right":
		return "右"
	case "center":
		return "中"
	}
	return p
}

// defaultBgAlpha 是默认背景透明度:64% 透明(约等于旧版 92/255 的黑底)。
const defaultBgAlpha = 64

// edgePercents 是「声音体型阈值」的两个档位(头/尾各占的百分比)。
var edgePercents = []int{2, 4}

// defaultEdgePct 默认 4%:声音 >=92/<=-92,体型前后 4%。
const defaultEdgePct = 4

// edgeThreshold 把档位换算成声音阈值:2% → 96,4% → 92
// (声音范围是 -100..100,2% 对应两端各 4 点、4% 对应两端各 8 点)。
func edgeThreshold(pct int) int64 { return int64(100 - pct*2) }

// defaultSettings 是首次运行(还没有设置文件)时的默认值。
func defaultSettings() settings {
	return settings{Ver: settingsVer, FontScale: 100, Pos: "right", BgAlpha: defaultBgAlpha, EdgePct: defaultEdgePct}
}

// cfg 是全局设置。
var cfg = defaultSettings()

func settingsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "roco-overlay", "settings.json")
}

func validPercent(p int) bool {
	for _, v := range fontPercents {
		if v == p {
			return true
		}
	}
	return false
}

func validPos(p string) bool {
	for _, v := range posOptions {
		if v == p {
			return true
		}
	}
	return false
}

// validBgAlpha 只接受 0..100 且 10 的倍数。
func validBgAlpha(v int) bool { return v >= 0 && v <= 100 && v%10 == 0 }

// idleOptions 是「闲时隐藏窗口」的两个选项:是 / 否。
var idleOptions = []bool{true, false}

// validIdle 只接受是/否(这里任何 bool 都合法,保留函数方便以后扩展档位)。
func validIdle(bool) bool { return true }

// validEdgePct 只接受 2 或 4。
func validEdgePct(v int) bool {
	for _, p := range edgePercents {
		if p == v {
			return true
		}
	}
	return false
}

// edgeRatio 是体型标色用的比例(2% → 0.02,4% → 0.04)。
func edgeRatio() float64 { return float64(cfg.EdgePct) / 100 }

// loadSettings 读取上次保存的设置;读不到就用默认值。
// 老版本设置文件里多余的字段(比如已经删掉的 60 秒自动隐藏)会被忽略。
func loadSettings() {
	p := settingsPath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	// BgAlpha 用指针:老设置文件里没有这个字段时,不能把 0 当成「0% 透明」。
	var s struct {
		FontScale int    `json:"fontScale"`
		Pos       string `json:"pos"`
		BgAlpha   *int   `json:"bgAlpha"`
		EdgePct   int    `json:"edgePct"`
		IdleHide  bool   `json:"idleHide"`
	}
	if json.Unmarshal(b, &s) != nil {
		return
	}
	if validPercent(s.FontScale) {
		cfg.FontScale = s.FontScale
	}
	if validPos(s.Pos) {
		cfg.Pos = s.Pos
	}
	if s.BgAlpha != nil && validBgAlpha(*s.BgAlpha) {
		cfg.BgAlpha = *s.BgAlpha
	}
	if validEdgePct(s.EdgePct) {
		cfg.EdgePct = s.EdgePct
	}
	cfg.IdleHide = s.IdleHide
	cfg.Ver = settingsVer
	trace("设置已加载: 字体=%d%% 位置=%s 透明度=%d%% 阈值=%d%% 闲时隐藏=%v", cfg.FontScale, cfg.Pos, cfg.BgAlpha, cfg.EdgePct, cfg.IdleHide)
}

// saveSettings 把当前设置写回磁盘(失败只记日志,不影响使用)。
func saveSettings() {
	p := settingsPath()
	if p == "" {
		return
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		trace("保存设置失败: %v", err)
		return
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		trace("保存设置失败: %v", err)
		return
	}
	trace("设置已保存: 字体=%d%% 位置=%s 透明度=%d%% 阈值=%d%% 闲时隐藏=%v", cfg.FontScale, cfg.Pos, cfg.BgAlpha, cfg.EdgePct, cfg.IdleHide)
}

// bgAlphas 把「背景透明度 0..100」换算成黑色/粉色背景的 alpha。
// 0% = 完全不透明,100% = 完全透明(只剩文字)。
func bgAlphas() (black, pink uint32) {
	t := cfg.BgAlpha
	if t < 0 {
		t = 0
	}
	if t > 100 {
		t = 100
	}
	black = uint32(255 * (100 - t) / 100)
	pink = black + 28 // 粉色背景比黑色稍实一点(旧的 92/120 比例)
	if pink > 255 {
		pink = 255
	}
	return black, pink
}

// windowPos 按设置里的位置算窗口左上角:上/下/左/右/中。
func windowPos(pos string, screenW, screenH, w, h int32) (int32, int32) {
	switch pos {
	case "top":
		return clampPos((screenW - w) / 2), 0
	case "bottom":
		return clampPos((screenW - w) / 2), clampPos(screenH - h)
	case "left":
		return 0, clampPos((screenH - h) / 2)
	case "center":
		return clampPos((screenW - w) / 2), clampPos((screenH - h) / 2)
	}
	// right(默认)
	return clampPos(screenW - w), clampPos((screenH - h) / 2)
}

func clampPos(v int32) int32 {
	if v < 0 {
		return 0
	}
	return v
}
