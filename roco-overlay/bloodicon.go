package main

import (
	"bytes"
	"embed"
	"image"
	"image/png"
	"sync"
)

// 血脉图标:从洛克助手图鉴页的精灵贴图里抠出来的 59x67 小图标。
// 20/21/22(巨兽/黑魔法/异核)没有对应图标文件;缺文件就不画这个图标(列表宽度也不占位)。
//
//go:embed blood_icons/*.png
var bloodIconFS embed.FS

var (
	bloodIconOnce sync.Once
	bloodIconImg  = map[uint32]image.Image{}
)

func loadBloodIcons() {
	bloodIconOnce.Do(func() {
		entries, err := bloodIconFS.ReadDir("blood_icons")
		if err != nil {
			return
		}
		for _, e := range entries {
			var id uint32
			if _, err := fmtSscan(e.Name(), &id); err != nil {
				continue
			}
			raw, err := bloodIconFS.ReadFile("blood_icons/" + e.Name())
			if err != nil {
				continue
			}
			img, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				continue
			}
			bloodIconImg[id] = img
		}
	})
}

// bloodIcon 返回某条血脉的图标(没有则 nil)。
func bloodIcon(id uint32) image.Image {
	loadBloodIcons()
	return bloodIconImg[id]
}

// fmtSscan 从文件名 "12.png" 里取 id。
func fmtSscan(name string, id *uint32) (int, error) {
	var v uint32
	n := 0
	for _, c := range name {
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + uint32(c-'0')
		n++
	}
	if n == 0 {
		return 0, errNotNumber
	}
	*id = v
	return n, nil
}

type strErr string

func (e strErr) Error() string { return string(e) }

const errNotNumber = strErr("not a number")
