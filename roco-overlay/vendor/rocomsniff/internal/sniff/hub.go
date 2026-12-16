package sniff

import (
	"encoding/json"
	"sync"
)

// Hub 是极简的 SSE 广播器:每个订阅者一个带缓冲的 channel,写不过来就丢(界面下一帧会靠
// /api/messages 补齐,不能因为一个卡住的浏览器把抓包主流程拖死)。
type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

// NewHub 创建广播器。
func NewHub() *Hub {
	return &Hub{subs: make(map[chan []byte]struct{})}
}

// Subscribe 注册一个订阅者,返回接收 JSON 帧的 channel。
func (h *Hub) Subscribe() chan []byte {
	ch := make(chan []byte, 256)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe 注销订阅者并关闭 channel。
func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// Broadcast 把 v 序列化成 JSON 后广播给所有订阅者。
func (h *Hub) Broadcast(v any) {
	blob, err := json.Marshal(v)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- blob:
		default: // 订阅者太慢,直接丢这一帧
		}
	}
}

// Subscribers 返回当前订阅者数量。
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
