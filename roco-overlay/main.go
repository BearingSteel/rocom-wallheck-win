// roco-overlay:一个只有 200x200 的置顶小窗,自动抓包并显示最近遇到的龙棋士/野生精灵。
//
// 和主项目(rocom-sniff)共用抓包内核,但不带网页、不带服务器、不带落盘。
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"rocomsniff/internal/opname"
	"rocomsniff/internal/pump"
	"rocomsniff/internal/sniff"
)

// row 是窗口里的一条记录(一次战斗里的对手)。
type row struct {
	Name string
	Conf uint32
	// Base 是配置 id(base_conf):精灵种类的唯一标识,玩家改名也不变。
	// 六围/技能/身高体重范围都按它查,不按名字。
	Base      uint32
	Nature    string
	NaturePos string
	NatureNeg string
	At        time.Time
	HeightCM  uint32
	WeightG   uint32
	Voice     int64
	Blood     uint32
	Level     uint32
	Shiny     bool
	// Dragon 表示这条记录还是龙棋士伪装(0x1316 里的 conf=1646/base=9006)。
	// 这时只知道真实名字,但身高/体重/种类范围都还是伪装那份,不能拿来做百分比。
	Dragon bool
	// Active 表示这只精灵当前在场上(PVP 列表里标绿)。
	Active bool
	// MaxHP/CurHP 是对面精灵的血量上限/当前血量(只来自摘要节点的 battle_attr)。
	MaxHP uint32
	CurHP uint32
}

// spectateState 记录「最近一次进战是不是观战别人的对局」。
// 观战时不显示任何对面信息(正式版/调试版都一样)。
var spectateState struct {
	mu sync.Mutex
	on bool
}

func setSpectating(v bool) {
	spectateState.mu.Lock()
	spectateState.on = v
	spectateState.mu.Unlock()
}

func spectating() bool {
	spectateState.mu.Lock()
	defer spectateState.mu.Unlock()
	return spectateState.on
}

// applySpectate 用本次解析结果更新观战状态,返回是否应该隐藏战斗信息。
// 只有窗口里真的看到 0x1316(SpectateKnown)才更新,避免战斗开始包滚出窗口后误判。
func applySpectate(w sniff.WorldResult) bool {
	if w.SpectateKnown {
		setSpectating(w.Spectating)
	}
	return spectating()
}

var (
	mu   sync.Mutex
	rows []row // 当前要显示的记录(最新的一条)
	// rowsCutoff 是最近一次「战斗结束」的时间:比它旧的事件不再上屏。
	rowsCutoff time.Time

	// refreshCh 收到「有新的战斗/场景消息」时唤醒 collect,立即重算,不用干等定时器。
	refreshCh = make(chan struct{}, 1)
)

// clearRows 把窗口恢复成缺省占位,并记下战斗结束时间,防止 collect 又把旧战斗捞回来。
func clearRows(at time.Time) {
	mu.Lock()
	rows = nil
	rowsCutoff = at
	mu.Unlock()
	pvpReset()
}

// displayCutoff 返回当前的上屏时间下限。
func displayCutoff() time.Time {
	mu.Lock()
	defer mu.Unlock()
	return rowsCutoff
}

// pvpMaxRows 是 PVP 对手列表最多显示的行数。
const pvpMaxRows = 12

// pvpState 是 PVP 对手列表:每见到一只对面精灵,把名字/血脉/性格记下来。
var pvpState struct {
	mu        sync.Mutex
	active    bool
	start     time.Time
	list      []row
	activeKey string
	activeAt  time.Time
	// ownGIDs/ownKeys 记住我方精灵身份(整场战斗有效)。
	// WorldView 只回看最近若干条消息,开局 0x1316 会先被挤出窗口;
	// 如果每次都用当前窗口重算,对面换人包里的我方精灵就会被当成对手。
	ownGIDs map[uint64]bool
	ownKeys map[string]bool
}

func pvpReset() {
	pvpState.mu.Lock()
	pvpState.active = false
	pvpState.start = time.Time{}
	pvpState.list = nil
	pvpState.activeKey = ""
	pvpState.activeAt = time.Time{}
	pvpState.ownGIDs = nil
	pvpState.ownKeys = nil
	pvpState.mu.Unlock()
}

func pvpActive() bool {
	pvpState.mu.Lock()
	defer pvpState.mu.Unlock()
	return pvpState.active
}

func pvpSnapshot() []row {
	pvpState.mu.Lock()
	defer pvpState.mu.Unlock()
	return append([]row(nil), pvpState.list...)
}

func pvpKey(r row) string {
	if r.Conf != 0 {
		return fmt.Sprintf("%d/%d/%d", r.Conf, r.HeightCM, r.WeightG)
	}
	return fmt.Sprintf("%s/%d/%d", r.Name, r.HeightCM, r.WeightG)
}

// pvpUnitKey 是战斗单位的身份键:优先用实例 gid,没有 gid 才退回 conf+身高+体重。
func pvpUnitKey(u sniff.WorldUnit) string {
	if u.GID != 0 {
		return fmt.Sprintf("gid:%d", u.GID)
	}
	return pvpKey(row{Name: u.Name, Conf: u.Conf, HeightCM: u.HeightCM, WeightG: u.WeightG})
}

func pvpAddLocked(r row) string {
	if r.Name == "" {
		return ""
	}
	key := pvpKey(r)
	for i := range pvpState.list {
		if pvpKey(pvpState.list[i]) == key {
			// 同一只:等级可能在对局中变化,以最新事件为准;
			// 旧记录里更完整的性格/血脉等字段继续保留。
			old := pvpState.list[i]
			if r.Level == 0 {
				r.Level = old.Level
			}
			if r.Nature == "" {
				r.Nature, r.NaturePos, r.NatureNeg = old.Nature, old.NaturePos, old.NatureNeg
			}
			if r.Blood == 0 {
				r.Blood = old.Blood
			}
			if r.Voice == 0 {
				r.Voice = old.Voice
			}
			if r.At.IsZero() {
				r.At = old.At
			}
			if r.MaxHP == 0 {
				r.MaxHP, r.CurHP = old.MaxHP, old.CurHP
			}
			r.Active = old.Active
			pvpState.list[i] = r
			return key
		}
	}
	pvpState.list = append(pvpState.list, r)
	if len(pvpState.list) > pvpMaxRows {
		pvpState.list = pvpState.list[:pvpMaxRows]
	}
	return key
}

// pvpSetActiveLocked 把当前在场的那只标成 Active,其余清掉。
func pvpSetActiveLocked(key string) {
	for i := range pvpState.list {
		pvpState.list[i].Active = pvpKey(pvpState.list[i]) == key
	}
	pvpState.activeKey = key
}

// updatePVP 从 0x1316(开局双方队伍)、0x1324(换人)、0x131a(战斗详情)累积对手列表。
// 0x1324 比 0x131a 早约 4 秒,所以性格/血脉能提前显示;
// 而对面的换人并不总会发 0x1324,很多情况只有 0x131a,所以两者都要用。
func updatePVP(w sniff.WorldResult) {
	cutoff := displayCutoff()
	var start time.Time
	for _, ev := range w.Events {
		// 已经结束的 PVP 开始包还在缓冲里时,不能把它重新激活。
		if ev.Kind == "battle" && ev.PVP && ev.Time.After(start) && ev.Time.After(cutoff) {
			start = ev.Time
		}
	}
	pvpState.mu.Lock()
	defer pvpState.mu.Unlock()
	if !start.IsZero() && (pvpState.start.IsZero() || start.After(pvpState.start)) {
		pvpState.active = true
		pvpState.start = start
		pvpState.list = nil
		pvpState.activeKey = ""
		pvpState.activeAt = time.Time{}
		pvpState.ownGIDs = nil
		pvpState.ownKeys = nil
	}
	if !pvpState.active {
		return
	}
	// 事件是新到旧;反过来按时间顺序加,列表就是对手上场顺序。
	evs := append([]sniff.WorldEvent(nil), w.Events...)
	for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
		evs[i], evs[j] = evs[j], evs[i]
	}

	// 收集自己队伍的精灵身份,并累计到整场战斗(不随消息窗口滚掉)。
	// 0x1316 的 #6/#5、0x131a 的 #44/#3、0x1324 里 uid 是本机的 #45 都标了 self。
	if pvpState.ownGIDs == nil {
		pvpState.ownGIDs = map[uint64]bool{}
	}
	if pvpState.ownKeys == nil {
		pvpState.ownKeys = map[string]bool{}
	}
	for _, ev := range evs {
		for _, u := range ev.Units {
			if u.Side != "self" {
				continue
			}
			if u.GID != 0 {
				pvpState.ownGIDs[u.GID] = true
			}
			// 两种身份键都记:换人包里的我方精灵可能没有 gid,只能按 conf/身高/体重认。
			pvpState.ownKeys[pvpUnitKey(u)] = true
			pvpState.ownKeys[pvpKey(row{Name: u.Name, Conf: u.Conf, HeightCM: u.HeightCM, WeightG: u.WeightG})] = true
		}
	}

	for _, ev := range evs {
		if ev.Kind != "battle" || ev.Time.Before(pvpState.start) {
			continue
		}
		// 0x1316 开局、0x1324 换人、0x131a 战斗详情都带「当前在场」的敌方单位。
		// 实战里对面换人经常只有 0x131a(没有 0x1324),所以这三条都要更新标绿,
		// 否则绿名会一直停在上一个对手身上。
		markActive := ev.Opcode == 0x1316 || ev.Opcode == 0x1324 || ev.Opcode == 0x131a
		var firstKey string
		for _, u := range ev.Units {
			if u.Side != "enemy" || u.Level == 0 {
				continue
			}
			// 双保险:即使阵营判断漏了,也把我方精灵挡掉。
			// 有 gid 时只认 gid(避免和对面同种同体型的精灵误伤);没有 gid 才退回 conf/身高/体重。
			if u.GID != 0 {
				if pvpState.ownGIDs[u.GID] {
					continue
				}
			} else if pvpState.ownKeys[pvpUnitKey(u)] ||
				pvpState.ownKeys[pvpKey(row{Name: u.Name, Conf: u.Conf, HeightCM: u.HeightCM, WeightG: u.WeightG})] {
				continue
			}
			name := petName(u)
			if isDragon(w, u.Conf, u.Base) {
				name = realNameFromEvents(w.Events, w, ev.Time)
				if name == "" {
					name = cachedRealPetName(ev.Time)
				}
				if name == "" {
					name = "？？？"
				}
			}
			key := pvpAddLocked(row{
				Name: name, Conf: u.Conf, Base: u.Base, Nature: u.NatureNM, NaturePos: u.NaturePos, NatureNeg: u.NatureNeg,
				At: ev.Time, HeightCM: u.HeightCM, WeightG: u.WeightG, Voice: u.Voice, Blood: u.Blood, Level: u.Level,
				MaxHP: u.MaxHP, CurHP: u.CurHP,
			})
			if firstKey == "" {
				firstKey = key
			}
		}
		if markActive && firstKey != "" && !ev.Time.Before(pvpState.activeAt) {
			pvpSetActiveLocked(firstKey)
			pvpState.activeAt = ev.Time
		}
	}
}

// realPetCache 记住最近一次龙棋士动作 #6 指向的真实精灵名,
// 供随后 0x131a(龙棋士)把声音等字段补到真实精灵上。
var realPetCache struct {
	mu   sync.Mutex
	name string
	at   time.Time
}

func noteRealPet(name string, at time.Time) {
	if name == "" {
		return
	}
	realPetCache.mu.Lock()
	defer realPetCache.mu.Unlock()
	if !at.Before(realPetCache.at) {
		realPetCache.name = name
		realPetCache.at = at
	}
}

func cachedRealPetName(before time.Time) string {
	realPetCache.mu.Lock()
	defer realPetCache.mu.Unlock()
	if realPetCache.name == "" || realPetCache.at.After(before) || before.Sub(realPetCache.at) > 10*time.Minute {
		return ""
	}
	return realPetCache.name
}

// wakeCollect 非阻塞地叫醒 collect。
// 100ms 内只叫一次:登录/进场景时 0x0414 可能瞬间来很多条,不必每条都全量重扫。
var wakeState struct {
	mu   sync.Mutex
	last time.Time
}

func wakeCollect() {
	wakeState.mu.Lock()
	if time.Since(wakeState.last) < 100*time.Millisecond {
		wakeState.mu.Unlock()
		return
	}
	wakeState.last = time.Now()
	wakeState.mu.Unlock()
	select {
	case refreshCh <- struct{}{}:
	default:
	}
}

// version 会在构建时用 -ldflags "-X main.version=..." 覆盖(build.sh 每次自动 +1)。
var version = "0.9.7"

// appName 是程序名(窗口标题 / 托盘提示 / 弹框标题)。
// 调试版打包时用 -ldflags "-X main.appName=RocoWallhack-debug" 换个名字,方便区分。
var appName = "RocoWallhack"

// debugBuild 标记调试版(RocoWallhack-debug.exe):
// 把本次启动抓到的解密消息写到 exe 所在目录下的 txt/bin。
// 显示逻辑正式版和调试版一致(都不再按 60 级隐藏性格/血脉)。
//
// 由 build.sh 用 -ldflags "-X main.debugBuild=1" 打开;正式版保持 "0",不落盘。
var debugBuild = "0"

func isDebugBuild() bool { return debugBuild == "1" }

var (
	pcapFlag  = flag.String("pcap", "", "离线回放 pcap(测试用,正常双击不需要)")
	debugFlag = flag.Bool("debug", false, "不开窗口,只把结果打印到控制台(测试用)")
)

func main() {
	log.SetFlags(log.Ltime)
	setupLog()
	loadSettings()
	// 没有控制台:任何 panic 都要能看见(弹框 + 写日志),否则就是“闪退”
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("%v\n\n%s", r, debug.Stack())
			log.Printf("崩溃: %s", msg)
			fatalWindow(appName+" 崩溃", msg)
		}
	}()
	flag.Parse()
	parsePetRanges()
	// 一台电脑只允许开一个实例
	if !SingleInstanceOK() {
		log.Printf("已有实例在运行,退出")
		fatalWindow(appName, "已有本程序在运行，请退出后重试")
		return
	}
	log.Printf("启动: version=%s args=%v", version, os.Args[1:])
	trace("main 开始")

	// 调试版:把本次启动抓到的解密消息写进 exe 目录下的 txt,方便排查。
	// 正式版 startDebugDump 返回 nil,不碰磁盘。
	dumper := startDebugDump()
	if dumper != nil {
		defer dumper.Close()
	}
	onMsg := func(m *sniff.Msg) {
		// 战斗/场景/进场景消息一到就唤醒 collect,不再干等定时器。
		switch m.Opcode {
		case 0x132c:
			// 战斗结束:窗口立刻恢复缺省占位。
			setSpectating(false)
			markSessionEnd(m.Session, m.Time)
			clearRows(m.Time)
			wakeCollect()
		case sniff.OpEnterSceneRsp, sniff.OpTeleportNotify:
			// 进场景/传送通常意味着已经离开观战(或换了一张图),清掉观战状态,
			// 免得一直停在「隐藏」上。
			setSpectating(false)
			wakeCollect()
		case 0x131a, 0x1316, 0x1324, 0x0414:
			wakeCollect()
		}
		if dumper != nil {
			dumper.OnMsg(m)
		}
	}

	c := sniff.New(sniff.Config{
		BufSize:    600,
		MaxBytes:   32 << 20,
		MaxBody:    1 << 20,
		Names:      opname.New(),
		NameByConf: nameByConf,
		DragonConf: dragonConf,
		DragonBase: dragonBase,
		OnMsg:      onMsg,
	})

	if dumper != nil {
		dumper.uid = c.UID
	}

	if *pcapFlag != "" {
		go func() {
			if err := pump.File(c, strings.Split(*pcapFlag, ","), 8195); err != nil {
				log.Printf("回放失败: %v", err)
			}
		}()
		go collect(c, dumper)
		if *debugFlag {
			debugLoop()
		} else {
			runWindow()
		}
		return
	}

	trace("collector 已创建,准备开窗口")
	// 先开窗口(窗口是主线程的消息循环),抓包放到后台:
	// 这样即使抓包失败(没装 Npcap / 没管理员权限),窗口也会先出现,错误用弹框提示。
	go func() {
		defer func() {
			if r := recover(); r != nil {
				trace("抓包协程崩溃: %v", r)
				fatalWindow(appName+" 抓包崩溃", fmt.Sprint(r))
			}
		}()
		if err := startCapture(c); err != nil {
			log.Printf("抓包启动失败: %v", err)
			fatalWindow(appName+" 抓包失败", err.Error())
		}
	}()
	go collect(c, dumper)
	if *debugFlag {
		debugLoop()
		return
	}
	runWindow() // 阻塞到窗口关闭
}

// startCapture 枚举网卡并开始实时抓包。
func startCapture(c *sniff.Collector) error {
	devs, err := pump.Select(nil)
	if err != nil {
		return fmt.Errorf("枚举网卡失败: %w", err)
	}
	if len(devs) == 0 {
		return fmt.Errorf("没有找到可用网卡(需要 Npcap,并建议用管理员权限运行)")
	}
	bpf := pump.DefaultBPF(8195)
	var opened int
	var lastErr error
	for _, d := range devs {
		stop, lerr := pump.Live(c, d, 8195, bpf, 262144, 100)
		if lerr != nil {
			lastErr = lerr
			log.Printf("网卡 %s 打开失败: %v", d.Desc, lerr)
			continue
		}
		opened++
		_ = stop
	}
	if opened == 0 {
		return fmt.Errorf("所有网卡都打不开(检查 Npcap 是否安装并运行): %v", lastErr)
	}
	log.Printf("抓包已启动:%d 块网卡,过滤 %q", opened, bpf)
	return nil
}

// debugLoop 在控制台里每秒打印一次,方便在 Linux 上验证解析。
func debugLoop() {
	for {
		fmt.Println("-----")
		lines, bg := snapshot(time.Now())
		for _, ln := range lines {
			fmt.Println(ln.Text)
		}
		fmt.Println("背景:", bg)
		time.Sleep(time.Second)
	}
}

// ── 多账号 ────────────────────────────────────────────────
//
// 每个游戏客户端是一条独立 TCP 会话(WorldEvent.Session)。多个账号同时在线时,
// 按会话各自维护一张「当前战斗卡片」;窗口显示最新进入战斗的那个账号,
// 它退出战斗后再回退到还在战斗的其他账号。
type sessionCard struct {
	row row
	at  time.Time // 这张卡片对应的最新战斗事件时间
	end time.Time // 该会话最近一次战斗结束时间(At <= end 的旧战斗不再显示)
}

var (
	sessionCards = map[string]*sessionCard{}
	// sessionEnds 记住每条会话最近一次战斗结束时间(即使当时还没卡片,也要挡住旧战斗)。
	sessionEnds = map[string]time.Time{}
)

// markSessionEnd 记录某条会话的战斗结束时间。
func markSessionEnd(session string, at time.Time) {
	if at.After(sessionEnds[session]) {
		sessionEnds[session] = at
	}
	if c := sessionCards[session]; c != nil && !at.Before(c.at) {
		c.end = at
	}
}

// filterSession 只保留某条会话的事件(没有 Session 的旧事件保留,兼容老数据)。
func filterSession(w sniff.WorldResult, session string) sniff.WorldResult {
	out := w
	out.Events = make([]sniff.WorldEvent, 0, len(w.Events))
	for _, ev := range w.Events {
		if ev.Session == "" || ev.Session == session {
			out.Events = append(out.Events, ev)
		}
	}
	return out
}

// updateSessionCards 按会话更新卡片,并把最新的那张放到窗口上。
// 返回 false 表示这批事件没有会话信息(交给旧的单账号逻辑)。
func updateSessionCards(w sniff.WorldResult, dumper *captureDumper) bool {
	has := false
	sessions := map[string]bool{}
	for _, ev := range w.Events {
		if ev.Session == "" {
			continue
		}
		has = true
		sessions[ev.Session] = true
		if ev.Kind == "finish" {
			markSessionEnd(ev.Session, ev.Time)
		}
	}
	if !has {
		return false
	}

	changed := false
	for session := range sessions {
		sub := filterSession(w, session)
		out := rowsFromWorld(sub)
		if len(out) == 0 {
			continue
		}
		r := out[0]
		if !r.At.After(sessionEnds[session]) {
			continue // 这张是已经结束的旧战斗
		}
		cur := sessionCards[session]
		if cur != nil {
			if r.At.Before(cur.at) {
				continue
			}
			carryFullInfo(&r, cur.row)
		}
		applyShinyFromEvents(sub, &r)
		if cur == nil {
			sessionCards[session] = &sessionCard{row: r, at: r.At}
			changed = true
		} else {
			if cur.row.Name != r.Name || r.At.After(cur.at) {
				changed = true
			}
			cur.row, cur.at = r, r.At
		}
	}

	var best *sessionCard
	for _, c := range sessionCards {
		if !c.at.After(c.end) {
			continue
		}
		if best == nil || c.at.After(best.at) {
			best = c
		}
	}

	mu.Lock()
	if best == nil {
		rows = nil
	} else {
		if len(rows) == 0 || rows[0].Name != best.row.Name || !rows[0].At.Equal(best.row.At) {
			changed = true
		}
		rows = []row{best.row}
	}
	mu.Unlock()

	if changed && dumper != nil && best != nil {
		dumper.OnRows(best.row)
	}
	return true
}

// collect 从抓包缓冲里提炼要显示的对手。
// 平时 500ms 兜底扫一次;收到战斗/场景消息时由 onMsg 叫醒,立即重算。
func collect(c *sniff.Collector, dumper *captureDumper) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-refreshCh:
		}
		w := c.WorldView(600)
		// 观战:最近一次 0x1316 里没有自己的玩家块 → 不是我的战斗。
		// 只在正式版隐藏;调试版本就是用来排查/看数据的,PVP 列表照常显示。
		if applySpectate(w) && !isDebugBuild() {
			trace("观战状态:隐藏战斗信息")
			mu.Lock()
			rows = nil
			mu.Unlock()
			pvpReset()
			continue
		}
		updatePVP(w)
		if pvpActive() {
			// PVP 只在调试版用对手列表版式;正式版保持缺省,不显示 PVP 信息。
			if !isDebugBuild() {
				mu.Lock()
				rows = nil
				mu.Unlock()
			}
			continue
		}
		// 多账号:按会话分别维护卡片,取最新进入战斗的那个账号显示。
		if updateSessionCards(w, dumper) {
			continue
		}
		out := rowsFromWorld(w)
		if len(out) > 0 && !out[0].At.After(displayCutoff()) {
			// 这条是战斗结束前的旧数据,不要重新显示。
			out = nil
		}
		if len(out) == 0 {
			// 缓冲里暂时找不到新的战斗事件(可能被后续消息挤出窗口):
			// 保留上一次的结果,不要把已经显示的精灵清掉
			continue
		}
		applyShinyFromEvents(w, &out[0])
		changed := false
		mu.Lock()
		// 同一个个体的新生成记录只补名字/身高/体重,不要把旧的声音/性格/血脉清掉。
		if len(rows) > 0 {
			carryFullInfo(&out[0], rows[0])
		}
		// 只有出现「更新」的记录才替换,否则保留(避免老数据被顶掉)
		if len(rows) == 0 || !out[0].At.Before(rows[0].At) {
			if len(rows) == 0 || out[0].Name != rows[0].Name || out[0].At.After(rows[0].At) {
				trace("上屏: %s @%s", out[0].Name, out[0].At.Format("15:04:05"))
				changed = true
			}
			rows = out
		}
		mu.Unlock()
		// 调试版顺带记下「透视当时解析成了什么」,方便和原始消息对照
		if changed && dumper != nil {
			dumper.OnRows(out[0])
		}
	}
}

// textPart 是一行里可以单独着色的一段文字(目前用来把指定技能标绿)。
type textPart struct {
	Text  string
	Green bool
}

// textLine 是窗口里的一行:文本 + 是否用「名字」大字号。
type textLine struct {
	Text string
	// Parts 非空时按段绘制(每段可以有自己的颜色);Text 保留整行文本,用于测试/兜底。
	Parts []textPart
	// Tail 非空时:画在血脉图标后面的文字(PVP 列表里是「性格(↑↓)」)
	Tail  string
	Name  bool
	Gap   bool
	Green bool
	// Small 表示用小一号字体(目前用于身高/体重的范围行)。
	Small bool
	Blood uint32
	Shiny bool
	// IndentBy 非空时:该行左边界对齐到这段前缀文字的宽度之后(用于「(xx秒前)」对齐时间)
	IndentBy string
}

// pctOf 计算 v 在 [lo,hi] 区间里的百分比(0..100),保留最多 2 位小数并去掉多余的 0。
func pctOf(v, lo, hi float64) string {
	if hi <= lo {
		return ""
	}
	p := (v - lo) / (hi - lo) * 100
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return strconv.FormatFloat(p, 'f', 2, 64)
}

// trimNum 去掉小数点后多余的 0("10.00" → "10","5.50" → "5.5")。
func trimNum(s string) string {
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "0"
	}
	return s
}

// 需要标绿的技能名来自 pet_ranges.txt 的 `# 标绿技能:` 行(highlightSkills 在 petrange.go 里解析)。

// ── 窗口显示时机 ─────────────────────────────────────────
//
// 窗口启动后一直显示:右上角的 30 秒倒计时和「归零自动隐藏」都去掉了。
// 托盘里的「停止显示 / 恢复显示」只是用户手动临时隐藏/恢复。

var displayState struct {
	mu      sync.Mutex
	stopped bool
}

// windowVisible 返回窗口当前应不应该显示(只受托盘「停止显示」影响)。
func windowVisible() bool {
	displayState.mu.Lock()
	defer displayState.mu.Unlock()
	return !displayState.stopped
}

// stopDisplay 是托盘「停止显示」:在用户点「恢复显示」之前不自动出现。
func stopDisplay() {
	displayState.mu.Lock()
	displayState.stopped = true
	displayState.mu.Unlock()
}

// resumeDisplay 是托盘「恢复显示」:立刻恢复显示。
func resumeDisplay() {
	displayState.mu.Lock()
	displayState.stopped = false
	displayState.mu.Unlock()
}

// bgKind 是窗口背景的样式。
type bgKind int

const (
	bgKindNone bgKind = iota // 普通半透明黑底
	bgKindPink               // 身高/体重压边(粉色背景)
	bgKindBlue               // 声音正好 ±100(蓝色背景)
)

// snapshot 返回当前要画的文本行:PVP 用对手列表,其他用单卡片。
func snapshot(now time.Time) ([]textLine, bgKind) {
	if pvpActive() {
		// PVP 对手列表只在调试版启用;正式版在 PVP 中保持缺省占位。
		if !isDebugBuild() {
			return emptyCardLines(), bgKindNone
		}
		lines := pvpLines()
		// 资料区跟着「名字标绿」的那只走(当前在场)。
		if r, ok := activeRow(); ok {
			lines = appendPetInfo(lines, r)
		}
		return lines, bgKindNone
	}
	// 非 PVP 的卡片只显示基础信息;六围/技能资料区只在 PVP 对手列表下面显示。
	return snapshotCard(now)
}

// activeRow 返回 PVP 列表里当前在场(名字标绿)的那只。
func activeRow() (row, bool) {
	for _, r := range pvpSnapshot() {
		if r.Active {
			return r, true
		}
	}
	return row{}, false
}

// infoWidth 是资料区的折行宽度,按半角字符数算(中文算 2)。
const infoWidth = 30

// appendPetInfo 在列表下面追加当前精灵的资料(六围 + 技能)。
// 没有这只精灵的资料时原样返回。
func appendPetInfo(lines []textLine, r row) []textLine {
	info := petInfoLines(r)
	if len(info) == 0 {
		return lines
	}
	out := append(lines, textLine{Gap: true})
	return append(out, info...)
}

// petInfoLines 生成一只精灵的资料行。顺序:六围、等级技能、技能石技能、血脉技能。
func petInfoLines(r row) []textLine {
	if r.Dragon {
		// 伪装阶段只有真实名字,六围/技能/范围都还是龙棋士那份,先不显示。
		return nil
	}
	pg, ok := lookupRow(r)
	if !ok {
		return nil
	}
	var lines []textLine
	// 精灵被玩家改名时,额外标出配置里的种类名,免得「黑猫巫师」配着水灵的六围看不懂。
	if pg.name != "" && pg.name != r.Name {
		lines = append(lines, textLine{Text: "种类：" + pg.name})
	}
	if pg.hasRace {
		segs := make([]string, 0, 6)
		for i, label := range raceLabels {
			segs = append(segs, fmt.Sprintf("%s%d", label, pg.race[i]))
		}
		for _, t := range wrapSegs("六围：", segs) {
			lines = append(lines, textLine{Text: t})
		}
	}
	if len(pg.levelSkills) > 0 {
		// 只显示技能名(等级编号在悬浮窗里太占地方,资料里仍然保留)。
		segs := make([]skillSeg, 0, len(pg.levelSkills))
		for _, sk := range pg.levelSkills {
			segs = append(segs, skillSeg{text: sk.Name, green: highlightSkills[sk.Name]})
		}
		lines = append(lines, wrapSkillSegs("等级技能：", segs)...)
	}
	if len(pg.machineSkills) > 0 {
		segs := make([]skillSeg, 0, len(pg.machineSkills))
		for _, name := range pg.machineSkills {
			segs = append(segs, skillSeg{text: name, green: highlightSkills[name]})
		}
		lines = append(lines, wrapSkillSegs("技能石技能：", segs)...)
	}
	if skill, label := pg.bloodSkill(r.Blood); skill != "" {
		lines = append(lines, wrapSkillSegs("血脉技能（"+label+"）：",
			[]skillSeg{{text: skill, green: highlightSkills[skill]}})...)
	}
	return lines
}

// wrapSegs 把若干片段拼成不超过 infoWidth 的若干行,首行带 prefix,
// 续行用等宽的空格对齐到 prefix 之后。
func wrapSegs(prefix string, segs []string) []string {
	indent := strings.Repeat(" ", displayWidth(prefix))
	var out []string
	cur := prefix
	curW := displayWidth(prefix)
	empty := true // 当前行是否还没有任何片段
	for _, seg := range segs {
		w := displayWidth(seg)
		if !empty && curW+1+w > infoWidth {
			out = append(out, cur)
			cur, curW, empty = indent, displayWidth(indent), true
		}
		if !empty {
			cur += " "
			curW++
		}
		cur += seg
		curW += w
		empty = false
	}
	if !empty {
		out = append(out, cur)
	}
	return out
}

// skillSeg 是资料区里的一个技能片段(是否标绿)。
type skillSeg struct {
	text  string
	green bool
}

// wrapSkillSegs 和 wrapSegs 一样折行,但每一段带颜色,输出成 textLine.Parts。
func wrapSkillSegs(prefix string, segs []skillSeg) []textLine {
	indent := strings.Repeat(" ", displayWidth(prefix))
	var out []textLine

	cur := []textPart{{Text: prefix}}
	curW := displayWidth(prefix)
	empty := true
	for _, seg := range segs {
		w := displayWidth(seg.text)
		if !empty && curW+1+w > infoWidth {
			out = append(out, textLine{Text: partsText(cur), Parts: cur})
			cur = []textPart{{Text: indent}}
			curW = displayWidth(indent)
			empty = true
		}
		if !empty {
			cur = append(cur, textPart{Text: " "})
			curW++
		}
		cur = append(cur, textPart{Text: seg.text, Green: seg.green})
		curW += w
		empty = false
	}
	if !empty {
		out = append(out, textLine{Text: partsText(cur), Parts: cur})
	}
	return out
}

// partsText 把分段拼回整行文本。
func partsText(parts []textPart) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// displayWidth 估算文本的显示宽度:全角字符算 2,其余算 1。
func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r < 0x1100:
			w++
		case r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF, r >= 0xAC00 && r <= 0xD7A3,
			r >= 0xF900 && r <= 0xFAFF, r >= 0xFE30 && r <= 0xFE6F,
			r >= 0xFF00 && r <= 0xFF60, r >= 0xFFE0 && r <= 0xFFE6:
			w += 2
		default:
			w++
		}
	}
	return w
}

// pvpLines 是 PVP 版式:每只对手一行「名字 Lv等级 + 血脉图标 + 性格(↑↓)」,
// 不显示身高/体重/声音。
func pvpLines() []textLine {
	list := pvpSnapshot()
	if len(list) == 0 {
		return []textLine{{Text: "PVP 对手信息获取中…"}}
	}
	lines := make([]textLine, 0, len(list))
	for _, r := range list {
		nature := r.Nature
		if nature == "" {
			nature = "-"
		}
		if r.NaturePos != "" && r.NatureNeg != "" {
			nature += fmt.Sprintf("（%s↑ %s↓）", r.NaturePos, r.NatureNeg)
		}
		name := displayName(r)
		// 等级在对局中可能变化(新机制),所以每次刷新都带上当前等级。
		if r.Level > 0 {
			name += fmt.Sprintf(" Lv%d", r.Level)
		}
		// 血量只给调试版 PVP 用(正式版不会走到 pvpLines)。
		if isDebugBuild() && r.MaxHP > 0 {
			name += fmt.Sprintf(" 血量：%d/%d", r.CurHP, r.MaxHP)
		}
		lines = append(lines, textLine{Text: name, Blood: r.Blood, Tail: nature, Green: r.Active})
	}
	return lines
}

// emptyCardLines 是没数据/正式版 PVP 时的缺省占位。
func emptyCardLines() []textLine {
	return []textLine{
		{Text: "名称：-", Name: true},
		{Text: "性格：-"},
		{Text: "时间：--:--:-- (---)"},
		{Text: "身高：-"},
		{Text: "体重：-"},
		{Text: "声音：-"},
	}
}

// idlePlaceholder 判断窗口当前是否处于「缺省占位」:没有任何数据显示。
// 正式版的 PVP 缺省占位也算闲时;调试版 PVP 有对手列表(即使为空也有提示),不算。
func idlePlaceholder() bool {
	if pvpActive() {
		return !isDebugBuild()
	}
	mu.Lock()
	n := len(rows)
	mu.Unlock()
	return n == 0
}

// snapshotCard 显示最近一只精灵的完整卡片。
func snapshotCard(now time.Time) ([]textLine, bgKind) {
	mu.Lock()
	list := append([]row(nil), rows...)
	mu.Unlock()
	if len(list) == 0 {
		return emptyCardLines(), bgKindNone
	}
	var lines []textLine
	bg := bgKindNone
	for i, r := range list {
		if i > 0 {
			lines = append(lines, textLine{Gap: true})
		}
		// 1) 声音达到阈值(2% → ±96,4% → ±92):只把「声音」这一行标绿,不改背景
		vTh := edgeThreshold(cfg.EdgePct)
		voiceGreen := r.Voice >= vTh || r.Voice <= -vTh
		// 2/3) 身高/体重落在范围的边沿标绿。
		// 只有实测值真的落在范围里才算「匹配到」;超出范围(比如龙棋士伪装时的
		// 身高体重、种类数据还没对上)一律当作未知:不显示百分比、范围小字,也不标绿,
		// 免得切换瞬间闪一下 100% 绿光。
		heightGreen, weightGreen := false, false
		heightText := "身高：" + fmtHeight(r.HeightCM)
		weightText := "体重：" + fmtWeight(r.WeightG)
		showH, showW := false, false
		if rg, ok := lookupRow(r); ok {
			ratio := edgeRatio()
			hv, wv := float64(r.HeightCM)/100, float64(r.WeightG)/1000
			if hv >= rg.hLow && hv <= rg.hHigh {
				showH = true
				heightGreen = atEdge(hv, rg.hLow, rg.hHigh, ratio)
				if ps := pctOf(hv, rg.hLow, rg.hHigh); ps != "" {
					heightText += " (" + trimNum(ps) + "%)"
				}
			}
			if wv >= rg.wLow && wv <= rg.wHigh {
				showW = true
				weightGreen = atEdge(wv, rg.wLow, rg.wHigh, ratio)
				if ps := pctOf(wv, rg.wLow, rg.wHigh); ps != "" {
					weightText += " (" + trimNum(ps) + "%)"
				}
			}
		}
		// 2) 声音压边 且 身高/体重压 5%(两者都满足)才用粉红背景;
		//    单独一项压边只标绿文字,背景保持黑色。
		if voiceGreen && (heightGreen || weightGreen) {
			bg = bgKindPink
		}
		// 3) 声音正好 ±100:背景蓝色,优先级最高
		if r.Voice == 100 || r.Voice == -100 {
			bg = bgKindBlue
		}
		// 声音范围固定 -100..100
		voiceText := "声音：-"
		if r.Nature != "" || r.Level != 0 {
			voiceText = fmt.Sprintf("声音：%+d (%s%%)", r.Voice, trimNum(pctOf(float64(r.Voice), -100, 100)))
		}
		// 不再按 60 级隐藏性格/血脉:PVP 全是 60 级,隐藏后卡片几乎没有有用信息。
		natureText, bloodID := "性格："+r.Nature, r.Blood
		if r.Nature == "" {
			natureText = "性格：-"
		}
		if r.NaturePos != "" && r.NatureNeg != "" {
			natureText += fmt.Sprintf("（%s↑ %s↓）", r.NaturePos, r.NatureNeg)
		}
		nameLine := textLine{Text: "名称：" + displayName(r), Name: true, Blood: bloodID}
		if r.Shiny {
			// 异色精灵:不显示血脉图标,替换成异色图标。
			nameLine.Blood = 0
			nameLine.Shiny = true
		}
		lines = append(lines,
			nameLine,
			textLine{Text: natureText},
			textLine{Text: fmt.Sprintf("时间：%s (%s)", r.At.Format("15:04:05"), relTime(now.Sub(r.At)))},
			textLine{Text: heightText, Green: heightGreen},
		)
		// 身高下面一行小字显示范围,和数值对齐(标签宽度由绘制时按正文字体量)。
		if rg, ok := lookupRow(r); ok && showH {
			lines = append(lines,
				textLine{Text: fmt.Sprintf("%s - %s m", fmtRange(rg.hLow), fmtRange(rg.hHigh)),
					Small: true, IndentBy: "身高："},
			)
		}
		lines = append(lines, textLine{Text: weightText, Green: weightGreen})
		if rg, ok := lookupRow(r); ok && showW {
			lines = append(lines,
				textLine{Text: fmt.Sprintf("%s - %s kg", fmtRangeW(rg.wLow), fmtRangeW(rg.wHigh)),
					Small: true, IndentBy: "体重："},
			)
		}
		lines = append(lines, textLine{Text: voiceText, Green: voiceGreen})
	}
	return lines, bg
}

// fmtRange 把身高范围值格式化成两位小数(0.54、0.78)。
func fmtRange(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

// fmtRangeW 把体重范围值格式化成三位小数(5.500、7.000)。
func fmtRangeW(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }

func fmtHeight(cm uint32) string {
	return strconv.FormatFloat(float64(cm)/100, 'f', -1, 64)
}

func fmtWeight(g uint32) string {
	// 抓包里的体重单位是克,精确到小数点后三位正好是 1g。
	return strconv.FormatFloat(float64(g)/1000, 'f', 3, 64)
}

// relTime 把时间差变成「20秒前 / 05分08秒前」。
func relTime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int(d.Seconds())
	switch {
	case sec < 60:
		return fmt.Sprintf("%d秒前", sec)
	case sec < 3600:
		return fmt.Sprintf("%02d分%02d秒前", sec/60, sec%60)
	default:
		return fmt.Sprintf("%d小时%02d分前", sec/3600, (sec%3600)/60)
	}
}

// myActor 是「自己」的场景动作发起者 id(0x0414 顶层 #3/#2)。
// 它通过「我打的那场战斗 vs 之前的场景生成」自动学出来:
// 同一个 conf 的野生精灵刚生成、几秒后就被我打了,那条生成消息的 actor 就是我的。
var (
	myActorMu sync.Mutex
	myActor   string
)

// learnMyActor 用一次「自己的战斗」反推自己的场景 actor id。
//
// 匹配条件:同一 conf、生成在战斗之前 60 秒内,而且身高/体重也对得上
// (战斗单位和场景生成里是同一组字段,身高体重一致才敢认定是同一只,
// 这样即使附近有人刚刷出同种精灵,也不会学错 actor)。
func learnMyActor(events []sniff.WorldEvent, battleTime time.Time, u sniff.WorldUnit) {
	myActorMu.Lock()
	defer myActorMu.Unlock()
	if myActor != "" || u.Conf == 0 {
		return
	}
	for _, ev := range events {
		if ev.Kind != "spawn" || ev.Actor == "" {
			continue
		}
		if battleTime.Sub(ev.Time) < 0 || battleTime.Sub(ev.Time) > 60*time.Second {
			continue
		}
		for _, sp := range ev.Spawns {
			// act 390(进战,自己那只 GID 非空)和 act 392(野生生成)都能配对;
			// 调用方会把战斗里的双方单位都传进来,哪只和生成记录对得上就用哪只。
			if (sp.ActNo != 390 && sp.ActNo != 392) || sp.Conf != u.Conf {
				continue
			}
			if u.HeightCM != 0 && sp.HeightCM != 0 && sp.HeightCM != u.HeightCM {
				continue
			}
			if u.WeightG != 0 && sp.WeightG != 0 && sp.WeightG != u.WeightG {
				continue
			}
			myActor = ev.Actor
			trace("学到自己的场景 actor=%s(由 %d 的生成→战斗配对)", myActor, u.Conf)
			return
		}
	}
}

// currentActor 返回已学到的自己的 actor(空串表示还没学到)。
func currentActor() string {
	myActorMu.Lock()
	defer myActorMu.Unlock()
	return myActor
}

// isDragon 判断一个配置是不是龙棋士(伪装)。
// WorldResult 里 DragonConf/DragonBase 为 0 表示调用方没设置,不能拿 0 去匹配。
func isDragon(w sniff.WorldResult, conf, base uint32) bool {
	if w.DragonConf != 0 && conf == w.DragonConf {
		return true
	}
	if w.DragonBase != 0 && base == w.DragonBase {
		return true
	}
	return false
}

// pickEnemyUnit 优先按 0x131a 的阵营标记取对面那只;
// 没有标记时按 Owner 排掉自己;再没有就退回最后一只(旧行为)。
func pickEnemyUnit(units []sniff.WorldUnit, owner uint32) sniff.WorldUnit {
	for i := len(units) - 1; i >= 0; i-- {
		if units[i].Side == "enemy" {
			return units[i]
		}
	}
	// 有阵营标记、但整条消息里没有「对面」:
	// 说明这只是自己/队友的消息(双人对战里队友不是敌方),不能退回「最后一只」,
	// 否则会先闪一帧队友的精灵。
	for _, u := range units {
		if u.Side != "" {
			return sniff.WorldUnit{}
		}
	}
	// 完全没有阵营标记的老数据:保留原来的兜底。
	if owner != 0 {
		for i := len(units) - 1; i >= 0; i-- {
			if units[i].Owner != 0 && units[i].Owner != owner {
				return units[i]
			}
		}
	}
	return units[len(units)-1]
}

// realNameFromEvents 在战斗前的场景动作里找龙棋士 #6 指向的真实精灵名。
func realNameFromEvents(events []sniff.WorldEvent, w sniff.WorldResult, before time.Time) string {
	for _, ev := range events {
		if ev.Kind != "spawn" {
			continue
		}
		// 0x1316 和 act390 可能只差几毫秒,且谁先谁后不固定,允许战斗前 1 秒内的生成记录。
		if ev.Time.After(before) {
			if ev.Time.Sub(before) > time.Second {
				continue
			}
		} else if before.Sub(ev.Time) > 10*time.Minute {
			continue
		}
		for _, sp := range ev.Spawns {
			if !isDragon(w, sp.Conf, sp.Base) {
				continue
			}
			if sp.RealName != "" {
				return sp.RealName
			}
			if sp.RealConf != 0 {
				if n := nameByConf(sp.RealConf); n != "" {
					return n
				}
			}
		}
	}
	return ""
}

// sameIndividual 判断两条记录是不是同一只精灵(同名字 + 同身高体重)。
func sameIndividual(a, b row) bool {
	return a.Name != "" && a.Name == b.Name && a.HeightCM == b.HeightCM && a.WeightG == b.WeightG
}

// carryFullInfo 用旧的完整记录补全新生成记录的缺省字段,
// 避免「龙棋士 → 原本精灵」阶段切换时声音/性格/血脉突然消失。
func carryFullInfo(dst *row, old row) {
	if dst.Level != 0 || !sameIndividual(old, *dst) {
		return
	}
	if dst.Base == 0 {
		dst.Base = old.Base
	}
	if dst.Conf == 0 {
		dst.Conf = old.Conf
	}
	dst.Level = old.Level
	dst.Nature = old.Nature
	dst.NaturePos = old.NaturePos
	dst.NatureNeg = old.NatureNeg
	dst.Voice = old.Voice
	dst.Blood = old.Blood
	dst.Shiny = dst.Shiny || old.Shiny
}

// rowsFromWorld 从大世界事件里挑出「最近一次自己参与的事件」。
//
// 数据来源:
//  1. 战斗详情 0x131a —— 带性格/声音/血脉,开打才有;
//  2. 场景生成 0x0414 act 392 —— 带身高/体重,野生精灵一刷出来就有,
//     但只接受 **actor 等于自己** 的那些,否则会把附近玩家面前刷出来的精灵也算进来。
//
// 两个来源按 **时间** 取较新的那个:击破一只、下一只刚在面前刷出来时,新的生成消息
// 比上一场战斗新,必须立刻顶上;不能因为缓冲里还留着上一场战斗就一直显示旧的
// (这是「都打完龙棋士、看见星辰虫了,卡片好几秒才刷新」的原因)。
func rowsFromWorld(w sniff.WorldResult) []row {
	// 事件从新到旧排好序,第一条符合的就是最近一场自己的战斗
	var battle *row
	for _, ev := range w.Events {
		// 0x1324 的换人/宠物明细里可能同时带自己队伍和对面(例如自己队里有泥吼牙),
		// 它没有可靠的阵营标记,不能拿来当单卡片的数据源,否则会短暂跳到自己的精灵。
		// 异色标记仍由 applyShinyFromEvents 扫描它,不受影响。
		if ev.Kind != "battle" || len(ev.Units) < 2 || ev.Opcode == 0x1324 {
			continue
		}
		// 0x131a 里自己/对方都可能排在最后,不能盲取最后一只:
		// 优先按 #44 下面的阵营标记挑对面,没有再退回原来的「最后一只」。
		u := pickEnemyUnit(ev.Units, w.OwnerUID)
		if w.OwnerUID != 0 && u.Owner != 0 && u.Owner != w.OwnerUID {
			continue
		}
		if u.Level == 0 {
			continue
		}
		// 龙棋士只是伪装,不是最终要显示的精灵:
		// 不再显示它,等 act390/391/392 或下一条真实 0x131a 出来。
		if isDragon(w, u.Conf, u.Base) {
			// 已经有更新的真实战斗时,不要再被更早的龙棋士伪装覆盖。
			if battle != nil {
				break
			}
			// 龙棋士只是伪装:名字换成动作 #6 指向的真实精灵,
			// 声音/等级/性格/血脉/身高体重继续用这条 0x131a 的
			// (实测这些字段和击破后露出的精灵一致)。
			name := realNameFromEvents(w.Events, w, ev.Time)
			if name == "" {
				name = cachedRealPetName(ev.Time)
			}
			if name == "" {
				name = "？？？"
			} else {
				noteRealPet(name, ev.Time)
			}
			for _, su := range ev.Units {
				learnMyActor(w.Events, ev.Time, su)
			}
			battle = &row{
				Name: name, Conf: u.Conf, Base: u.Base, Dragon: true,
				Nature: u.NatureNM, NaturePos: u.NaturePos, NatureNeg: u.NatureNeg,
				At: ev.Time, HeightCM: u.HeightCM, WeightG: u.WeightG,
				Voice: u.Voice, Blood: u.Blood, Level: u.Level, Shiny: u.Shiny,
				MaxHP: u.MaxHP, CurHP: u.CurHP,
			}
			break
		}
		// 用这场战斗的双方单位反推自己的 actor:0x0414 里既可能带自己那只
		// (act 390),也可能带对面那只(act 392),哪只和生成记录对得上就用哪只。
		for _, su := range ev.Units {
			learnMyActor(w.Events, ev.Time, su)
		}
		if battle == nil {
			battle = &row{
				Name: petName(u), Conf: u.Conf, Base: u.Base, Nature: u.NatureNM, NaturePos: u.NaturePos, NatureNeg: u.NatureNeg,
				At: ev.Time, HeightCM: u.HeightCM, WeightG: u.WeightG,
				Voice: u.Voice, Blood: u.Blood, Level: u.Level, Shiny: u.Shiny,
				MaxHP: u.MaxHP, CurHP: u.CurHP,
			}
		}
	}

	// 自己面前/战斗进场时刷出来的敌方精灵。
	// act 390 是「进战」:一次带两只,自己的那只 GID 非空、敌方 GID 为空;
	// act 392 是野生精灵生成。两者都比 0x131a 早,先显示名字/身高/体重。
	var spawn *row
	act := w.OwnerActor
	if act == "" {
		act = currentActor()
	}
	if act != "" {
	searchSpawn:
		for _, ev := range w.Events {
			if ev.Kind != "spawn" || ev.Actor != act {
				continue
			}
			for i := len(ev.Spawns) - 1; i >= 0; i-- {
				sp := ev.Spawns[i]
				if sp.ActNo != 390 && sp.ActNo != 391 && sp.ActNo != 392 {
					continue
				}
				// act 390 里自己的宠物 GID 是场景 actor(非空),敌方才为空。
				// act 391 也可能带自己队伍的生成记录,同样按 actor 排除。
				if sp.GID != "" && sp.GID == act {
					continue
				}
				// 390/391 带非空 GID 的都是场景里已有实体的动作,可能是自己队伍的精灵;
				// 野怪/对面真正的生成记录 GID 为空。宁可等 0x131a,也不要短暂显示自己队伍。
				if (sp.ActNo == 390 || sp.ActNo == 391) && sp.GID != "" {
					continue
				}
				// 已经按自己的 actor 过滤过,这里只挡明显的脏数据,
				// 范围放宽一点,免得以后出了很小的新精灵反而被吃掉
				if sp.HeightCM < 1 || sp.HeightCM > 2000 || sp.WeightG < 1 || sp.WeightG > 20_000_000 {
					continue
				}
				name := sp.Name
				// 龙棋士是伪装:动作里 #6 已经带了击破后真正露出的精灵
				// (例如 #6=250474 → 花怨鳗),直接显示它,不再显示龙棋士。
				if isDragon(w, sp.Conf, sp.Base) {
					name = sp.RealName
					if name == "" && sp.RealConf != 0 {
						name = nameByConf(sp.RealConf)
					}
					if name == "" {
						continue
					}
				}
				if name == "" {
					// WorldView 一般已经补过名字;这里再兜一层。
					name = nameByConf(sp.Conf)
				}
				if name == "" {
					name = speciesName(sp.Base)
				}
				if name == "" {
					name = fmt.Sprintf("未知(%d)", sp.Conf)
				}
				if isDragon(w, sp.Conf, sp.Base) {
					noteRealPet(name, ev.Time)
				}
				spawn = &row{Name: name, Base: sp.Base, At: ev.Time, HeightCM: sp.HeightCM, WeightG: sp.WeightG,
					Dragon: isDragon(w, sp.Conf, sp.Base)}
				break searchSpawn
			}
		}
	}

	switch {
	case battle == nil && spawn == nil:
		return nil
	case spawn == nil:
		return []row{*battle}
	case battle == nil:
		return []row{*spawn}
	case spawn.At.After(battle.At):
		// 同一个个体的阶段切换(例如龙棋士 0x131a → act392 露出原本精灵):
		// 生成记录只有名字/身高/体重,不能把已经拿到的等级/性格/声音/血脉顶掉。
		if sameIndividual(*battle, *spawn) {
			return []row{*battle}
		}
		// 新的野生精灵已经刷出来了(哪怕还没开打):先显示名字/身高/体重
		return []row{*spawn}
	default:
		return []row{*battle}
	}
}

// applyShinyFromEvents 用 0x1324/0x131a 里的 #45=1 给当前这只补异色标记。
// 0x1324 比 0x131a 早几秒,所以异色图标能提前出现。
func applyShinyFromEvents(w sniff.WorldResult, r *row) {
	for _, ev := range w.Events {
		// 只认当前这次显示附近的事件,避免缓冲里上一只异色的标记串到新精灵上。
		if ev.Time.Before(r.At.Add(-2 * time.Second)) {
			continue
		}
		for _, u := range ev.Units {
			if u.Side != "enemy" || !u.Shiny {
				continue
			}
			if r.HeightCM != u.HeightCM || r.WeightG != u.WeightG {
				continue
			}
			if r.Level != 0 && u.Level != 0 && r.Level != u.Level {
				continue
			}
			r.Shiny = true
			return
		}
	}
}

// displayName 返回记录上屏用的名字:优先用抓包里的名字(可能是玩家改的名),
// 没有名字就用配置 id 查种类名,最后才退回「未知精灵」。
func displayName(r row) string {
	if r.Name != "" {
		return r.Name
	}
	if n := speciesName(r.Base); n != "" {
		return n
	}
	return "未知精灵"
}

// speciesName 按配置 id(base_conf)查精灵种类名;查不到返回空串。
func speciesName(base uint32) string {
	if base == 0 {
		return ""
	}
	if pg, ok := petRangesByID[base]; ok {
		return pg.name
	}
	return ""
}

func petName(u sniff.WorldUnit) string {
	if u.Name != "" {
		return u.Name
	}
	// 包里没带名字时,用配置 id 反查种类名,别显示「未知(3824)」。
	if n := speciesName(u.Base); n != "" {
		return n
	}
	if u.Base != 0 {
		return fmt.Sprintf("未知(%d)", u.Base)
	}
	return "未知精灵"
}

var _ = os.Exit

// setupLog 把日志写到 %AppData%\\roco-overlay\\overlay.log(每次启动覆盖)。
var tracePath string

// trace 把关键步骤同步追加到日志文件(不依赖 log 包,避免 windowsgui 下 stderr 报错影响写入)。
func trace(format string, args ...any) {
	if tracePath == "" {
		return
	}
	f, err := os.OpenFile(tracePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("15:04:05.000"), fmt.Sprintf(format, args...))
}

func setupLog() {
	dir, err := os.UserConfigDir()
	if err != nil {
		return
	}
	d := dir + string(os.PathSeparator) + "roco-overlay"
	_ = os.MkdirAll(d, 0o755)
	tracePath = d + string(os.PathSeparator) + "overlay.log"
	_ = os.WriteFile(tracePath, nil, 0o644)
	f, err := os.Create(tracePath)
	if err != nil {
		return
	}
	// 文件必须在前面:windowsgui 下 os.Stderr 是无效句柄,MultiWriter 会在它那里提前返回
	log.SetOutput(io.MultiWriter(f, os.Stderr))
}
