package main

import (
	"bytes"
	_ "embed"
	"image"
	"image/png"
	"sync"
)

// 异色图标:从用户提供的 32x32 原图抠掉透明边后得到 26x20 PNG,
// 非 PVP 模式命中异色精灵时用它替换血脉图标。
//
//go:embed shiny_icon.png
var shinyIconBytes []byte

var (
	shinyIconOnce sync.Once
	shinyIconImg  image.Image
)

func shinyIcon() image.Image {
	shinyIconOnce.Do(func() {
		img, err := png.Decode(bytes.NewReader(shinyIconBytes))
		if err == nil {
			shinyIconImg = img
		}
	})
	return shinyIconImg
}
