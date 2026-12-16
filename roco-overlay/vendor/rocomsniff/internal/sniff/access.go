package sniff

import (
	"net"
	"strings"
	"sync"
	"time"
)

// uploaders 记录「往云端上传过数据的 IP」。
//
// 抓包内容很敏感:云端网页只有这些 IP(以及显式配置的 -view-ips)能看「抓包」那一栏,
// 其它访客只能看静态整理结果。
type uploaderSet struct {
	mu  sync.Mutex
	ips map[string]time.Time
}

func (u *uploaderSet) remember(ip string) {
	ip = normalizeIP(ip)
	if ip == "" {
		return
	}
	u.mu.Lock()
	if u.ips == nil {
		u.ips = map[string]time.Time{}
	}
	u.ips[ip] = time.Now()
	u.mu.Unlock()
}

func (u *uploaderSet) has(ip string) bool {
	ip = normalizeIP(ip)
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok := u.ips[ip]
	return ok
}

func (u *uploaderSet) list() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, 0, len(u.ips))
	for ip := range u.ips {
		out = append(out, ip)
	}
	return out
}

// normalizeIP 去掉端口、IPv6 方括号与 ::ffff: 前缀。
func normalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimPrefix(s, "::ffff:")
	if net.ParseIP(s) == nil {
		return ""
	}
	return s
}

// RememberUploader 记录一次上传的来源 IP(供网页侧的可见性判断)。
func (c *Collector) RememberUploader(ip string) { c.uploaders.remember(ip) }

// UploaderIPs 返回所有上传过数据的 IP。
func (c *Collector) UploaderIPs() []string { return c.uploaders.list() }

// SetViewIPs 设置额外的可看抓包内容的 IP(来自 -view-ips)。
func (c *Collector) SetViewIPs(ips []string) {
	c.extraViewIPs = nil
	for _, ip := range ips {
		if n := normalizeIP(ip); n != "" {
			c.extraViewIPs = append(c.extraViewIPs, n)
		}
	}
}

// CanViewMessages 判断某个 IP 能不能看「抓包」内容:上传过的 IP、显式放行的 IP,
// 以及本机回环(服务器管理员自己调试)可以看。
func (c *Collector) CanViewMessages(ip string) bool {
	n := normalizeIP(ip)
	if n == "" {
		return false
	}
	if c.uploaders.has(n) {
		return true
	}
	for _, x := range c.extraViewIPs {
		if x == n {
			return true
		}
	}
	return n == "127.0.0.1" || n == "::1"
}
