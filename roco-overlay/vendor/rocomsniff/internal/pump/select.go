package pump

import (
	"fmt"
	"strconv"
	"strings"

	"rocomsniff/internal/npcap"
)

// Devices 枚举本机可抓包网卡。
func Devices() ([]npcap.Device, error) { return npcap.Devices() }

// Select 按用户给的 -iface 参数挑选网卡。specs 为空表示自动选择。
//
// 支持:序号(见 DevicesTable)、设备全名(\Device\NPF_{GUID})、描述子串(大小写不敏感,
// 如 wifi / realtek / ethernet)、关键字 loopback(回环)、all(全部物理网卡)。
func Select(specs []string) ([]npcap.Device, error) {
	all, err := Devices()
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return autoSelect(all), nil
	}
	var out []npcap.Device
	seen := map[string]bool{}
	add := func(d npcap.Device) {
		if !seen[d.Name] {
			seen[d.Name] = true
			out = append(out, d)
		}
	}
	for _, spec := range specs {
		s := strings.TrimSpace(spec)
		if s == "" {
			continue
		}
		switch strings.ToLower(s) {
		case "all":
			for _, d := range all {
				if !d.Loopback && !d.IsVirtual() {
					add(d)
				}
			}
			continue
		case "loopback", "lo":
			for _, d := range all {
				if d.Loopback {
					add(d)
				}
			}
			continue
		}
		matched := false
		// 序号(1 起,与 DevicesTable 一致)
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(all) {
			add(all[n-1])
			matched = true
		}
		for _, d := range all {
			if d.Name == s || strings.EqualFold(d.Name, s) {
				add(d)
				matched = true
			}
		}
		if matched {
			continue
		}
		low := norm(spec)
		var phys, virt []npcap.Device
		for _, d := range all {
			if strings.Contains(norm(d.Desc), low) || strings.Contains(norm(d.Name), low) {
				if d.IsVirtual() {
					virt = append(virt, d)
				} else {
					phys = append(phys, d)
				}
			}
		}
		// 「wifi」这类词会同时命中「Wi-Fi Direct 虚拟适配器」,有物理网卡时只取物理的。
		if len(phys) > 0 {
			for _, d := range phys {
				add(d)
			}
			matched = true
		} else if len(virt) > 0 {
			for _, d := range virt {
				add(d)
			}
			matched = true
		}
		if !matched {
			return nil, fmt.Errorf("没有匹配 %q 的网卡(用 -iface list 查看可用网卡)", s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有选中任何网卡")
	}
	return out, nil
}

// autoSelect 自动挑选:优先「非虚拟、非回环、且已连接(或状态未知)」的网卡;
// 一个都没有时退回全部非回环网卡,再不行就用回环(便于本机自测)。
func autoSelect(all []npcap.Device) []npcap.Device {
	var physical, anyNonLoop, loop []npcap.Device
	for _, d := range all {
		if d.Loopback {
			loop = append(loop, d)
			continue
		}
		anyNonLoop = append(anyNonLoop, d)
		if d.IsVirtual() {
			continue
		}
		if d.UnknownStatus || d.Connected {
			physical = append(physical, d)
		}
	}
	switch {
	case len(physical) > 0:
		return physical
	case len(anyNonLoop) > 0:
		return anyNonLoop
	default:
		return loop
	}
}

// norm 把网卡描述规格化:小写并去掉空格/连字符/下划线等,便于 "wifi" 匹配 "Wi-Fi"。
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r > 127:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// DevicesTable 生成网卡清单文本(-iface list 用)。
func DevicesTable(devs []npcap.Device) string {
	var sb strings.Builder
	sb.WriteString("序号  描述 / IPv4                                        状态        设备名\n")
	for i, d := range devs {
		state := "未知"
		switch {
		case d.Loopback:
			state = "回环"
		case d.Connected:
			state = "已连接"
		case d.UnknownStatus:
			state = "未知"
		default:
			state = "未连接"
		}
		if d.Wireless && !d.Loopback {
			state += "/无线"
		}
		name := d.Desc
		if d.IPv4 != "" {
			name = fmt.Sprintf("%s (%s)", name, d.IPv4)
		}
		fmt.Fprintf(&sb, "%-4d  %-52s %-12s %s\n", i+1, name, state, d.Name)
	}
	return sb.String()
}
