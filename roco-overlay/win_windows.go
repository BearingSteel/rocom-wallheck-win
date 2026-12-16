//go:build windows

package main

import (
	_ "embed"
	"fmt"
	"image"
	"image/color"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// 200 宽的自适应悬浮窗:
//   - 永久置顶、鼠标穿透、不抢焦点
//   - 背景 20% 黑(80% 透明),文字不透明且带描边
//   - 右下角托盘图标(应用图标),右键只有「退出」
//
// 背景半透明 + 文字不透明只能走 UpdateLayeredWindow:每帧把文字画进 32 位 DIB,
// 再按像素合成 alpha(背景 51/255,文字 255),最后整块贴到窗口上。

//go:embed appicon.ico
var iconBytes []byte

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	pRegisterClassExW = user32.NewProc("RegisterClassExW")
	pCreateWindowExW  = user32.NewProc("CreateWindowExW")
	pDefWindowProcW   = user32.NewProc("DefWindowProcW")
	pShowWindow       = user32.NewProc("ShowWindow")
	pGetMessageW      = user32.NewProc("GetMessageW")
	pTranslateMessage = user32.NewProc("TranslateMessage")
	pDispatchMessageW = user32.NewProc("DispatchMessageW")
	pPostQuitMessage  = user32.NewProc("PostQuitMessage")
	pSetTimer         = user32.NewProc("SetTimer")
	pGetClientRect    = user32.NewProc("GetClientRect")
	pGetWindowRect    = user32.NewProc("GetWindowRect")
	pFillRect         = user32.NewProc("FillRect")
	pSetWindowPos     = user32.NewProc("SetWindowPos")
	pMessageBoxW      = user32.NewProc("MessageBoxW")
	pGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	pGetDC            = user32.NewProc("GetDC")
	pReleaseDC        = user32.NewProc("ReleaseDC")
	pUpdateLayered    = user32.NewProc("UpdateLayeredWindow")
	pCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	pAppendMenuW      = user32.NewProc("AppendMenuW")
	pTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	pDestroyMenu      = user32.NewProc("DestroyMenu")
	pSetForegroundWin = user32.NewProc("SetForegroundWindow")
	pGetCursorPos     = user32.NewProc("GetCursorPos")
	pPostMessageW     = user32.NewProc("PostMessageW")
	pLoadImageW       = user32.NewProc("LoadImageW")
	pShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")

	pCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	pCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	pDeleteDC           = gdi32.NewProc("DeleteDC")
	pDeleteObject       = gdi32.NewProc("DeleteObject")
	pSelectObject       = gdi32.NewProc("SelectObject")
	pCreateSolidBrush   = gdi32.NewProc("CreateSolidBrush")

	pCreateFontW      = gdi32.NewProc("CreateFontW")
	pSetTextColor     = gdi32.NewProc("SetTextColor")
	pSetBkMode        = gdi32.NewProc("SetBkMode")
	pTextOutW         = gdi32.NewProc("TextOutW")
	pGetTextExtent    = gdi32.NewProc("GetTextExtentPoint32W")
	pGetStockObject   = gdi32.NewProc("GetStockObject")
	pGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	pCreateMutexW     = kernel32.NewProc("CreateMutexW")
	pSetLastError     = kernel32.NewProc("SetLastError")
)

const (
	wsPopup = 0x80000000

	wsExTopmost     = 0x00000008
	wsExTransparent = 0x00000020
	wsExToolWindow  = 0x00000080
	wsExLayered     = 0x00080000
	wsExNoActivate  = 0x08000000

	wmCreate    = 0x0001
	wmDestroy   = 0x0002
	wmTimer     = 0x0113
	wmApp       = 0x8000
	wmTray      = wmApp + 1
	wmRButtonUp = 0x0205
	wmLButtonUp = 0x0202
	wmNull      = 0x0000

	swShow = 5
	swHide = 0

	hwndTopmost   = ^uintptr(0)
	swpNoMove     = 0x0002
	swpNoSize     = 0x0001
	swpNoActivate = 0x0010

	nimAdd     = 0
	nimDelete  = 2
	nifMessage = 0x1
	nifIcon    = 0x2
	nifTip     = 0x4

	mfString    = 0x00000000
	mfChecked   = 0x00000008
	mfPopup     = 0x00000010
	mfSeparator = 0x00000800
	tpmReturn   = 0x0100
	tpmRightBtn = 0x0002
	tpmNonotify = 0x0080

	imageIcon      = 1
	lrLoadFromFile = 0x0010

	smCXScreen    = 0
	smCYScreen    = 1
	smCXMenuCheck = 71
	smCYMenuCheck = 72
	clrMenu       = 15
	clrMenuText   = 7
	mfByPosition  = 0x0400

	ulwAlpha = 2
)

// 颜色都是 COLORREF(0x00BBGGRR)
const (
	colText  = 0x00F0E3D7
	colName  = 0x00FDC593
	colDim   = 0x00988B7E
	colGreen = 0x0080DE4A // #4ADE80
	colEdge  = 0x00000000
)

// 100% 字号下的版面尺寸;实际绘制时按 cfg.FontScale 缩放。
const (
	basePadX      = int32(8)
	basePadTop    = int32(6)
	baseLineName  = int32(27)
	baseLineBody  = int32(23)
	baseLineHint  = int32(20)
	baseLineSmall = int32(18) // 小字行(15px 字体 + 行距)
	baseGapEntry  = int32(9)
	baseWidth     = int32(120)
)

// 菜单命令号(托盘右键菜单)
const (
	idToggleWin = 1
	idQuit      = 2
	idFontBase  = 100 // 100+下标:字体大小
	idPosBase   = 200 // 200+下标:窗口位置(上/下/左/右/中)
	idAlphaBase = 300 // 300+透明度/10:背景透明度 0..100
	idEdgeBase  = 400 // 400+下标:声音体型阈值(2%/4%)
	idIdleBase  = 500 // 500+下标:闲时隐藏窗口(是/否)
)

var hintLines = []string{"(先启动本工具，再登录游戏)", "电脑右下角图标右键退出"}

type rect struct{ L, T, R, B int32 }
type point struct{ X, Y int32 }
type sizeT struct{ cx, cy int32 }
type msgT struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}
type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}
type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}
type bitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}
type blendFunction struct {
	BlendOp             byte
	BlendFlags          byte
	SourceConstantAlpha byte
	AlphaFormat         byte
}

var (
	hMain uintptr
	// winVisible 是窗口当前实际的显隐状态(用于只在状态变化时调 ShowWindow)
	winVisible bool
	hTrayWnd   uintptr
	fontName   uintptr
	fontBody   uintptr
	fontHint   uintptr
	fontSmall  uintptr // 范围行用:正文的 75% 字号
	fontScale  float64 // 当前字体对应的缩放比例
	trayIcon   uintptr

	// 双缓冲 DIB:color 存颜色,mask 存不透明度
	dibColor, dibMask         uintptr
	dibColorBits, dibMaskBits uintptr
	memColor, memMask         uintptr
	dibW, dibH                int32
)

const hintText = ""

var wndProc = syscall.NewCallback(func(h uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCreate:
		hMain = h
		pSetTimer.Call(h, 1, 250, 0)
		return 0
	case wmTimer:
		renderFrame(h)
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(h, uintptr(msg), wparam, lparam)
	return r
})

var trayProc = syscall.NewCallback(func(h uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	if msg == wmTray {
		code := uint32(lparam & 0xFFFF)
		if code == wmRButtonUp || code == wmLButtonUp {
			showMenu(h)
		}
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(h, uintptr(msg), wparam, lparam)
	return r
})

func mustFont(height, weight int32) uintptr {
	face, _ := syscall.UTF16PtrFromString("Microsoft YaHei UI")
	f, _, _ := pCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 4, 0, // ANTIALIASED_QUALITY:避免 ClearType 彩边
		uintptr(unsafe.Pointer(face)))
	return f
}

// scaled 把 100% 下的像素值换算成当前字号下的像素值。
func scaled(v int32) int32 {
	r := int32(float64(v)*float64(cfg.FontScale)/100 + 0.5)
	if r < 1 {
		r = 1
	}
	return r
}

// ensureFonts 按当前字体大小创建(或在档位变化后重建)三套字体。
func ensureFonts() {
	s := float64(cfg.FontScale) / 100
	if fontName != 0 && fontScale == s {
		return
	}
	// 换字号前先把旧字体从 DC 里换出来,否则 DeleteObject 会失败(GDI 泄漏)
	stock, _, _ := pGetStockObject.Call(17)
	for _, mem := range []uintptr{memColor, memMask} {
		if mem != 0 {
			pSelectObject.Call(mem, stock)
		}
	}
	for _, f := range []uintptr{fontName, fontBody, fontHint, fontSmall} {
		if f != 0 {
			pDeleteObject.Call(f)
		}
	}
	fontName = mustFont(-scaled(23), 700)
	fontBody = mustFont(-scaled(20), 400)
	fontHint = mustFont(-scaled(17), 400)
	fontSmall = mustFont(-scaled(15), 400) // 正文 20px 的 75%
	fontScale = s
}

// ── 绘制 ─────────────────────────────────────────────────

func ensureDIB(w, h int32) bool {
	if dibColor != 0 && dibW == w && dibH == h {
		return true
	}
	if dibColor != 0 {
		pDeleteObject.Call(dibColor)
		pDeleteDC.Call(memColor)
	}
	if dibMask != 0 {
		pDeleteObject.Call(dibMask)
		pDeleteDC.Call(memMask)
	}
	screen, _, _ := pGetDC.Call(0)
	defer pReleaseDC.Call(0, screen)

	mk := func() (uintptr, uintptr, uintptr) {
		bi := bitmapInfoHeader{
			biSize:  uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			biWidth: w, biHeight: -h, // 负数 = 自上而下
			biPlanes: 1, biBitCount: 32, biCompression: 0,
		}
		mem, _, _ := pCreateCompatibleDC.Call(screen)
		var bits uintptr
		bmp, _, _ := pCreateDIBSection.Call(screen, uintptr(unsafe.Pointer(&bi)), 0,
			uintptr(unsafe.Pointer(&bits)), 0, 0)
		if bmp != 0 {
			pSelectObject.Call(mem, bmp)
		}
		return mem, bmp, bits
	}
	memColor, dibColor, dibColorBits = mk()
	memMask, dibMask, dibMaskBits = mk()
	dibW, dibH = w, h
	return dibColor != 0 && dibMask != 0
}

func drawTextTo(mem uintptr, font uintptr, text string, x, y int32, color uintptr) {
	if text == "" {
		return
	}
	u, err := syscall.UTF16FromString(text)
	if err != nil {
		return
	}
	pSetTextColor.Call(mem, color)
	pSetBkMode.Call(mem, 1) // transparent
	if font == 0 {
		font, _, _ = pGetStockObject.Call(17)
	}
	if font != 0 {
		pSelectObject.Call(mem, font)
	}
	pTextOutW.Call(mem, uintptr(x), uintptr(y), uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
}

// drawWithOutline 先画一圈描边(白色进 mask / 黑色进 color),再画正文。
func drawWithOutline(text string, x, y int32, color uintptr, font uintptr) {
	off := scaled(1)
	for dy := -off; dy <= off; dy++ {
		for dx := -off; dx <= off; dx++ {
			if dx == 0 && dy == 0 {
				continue
			}
			drawTextTo(memMask, font, text, x+dx, y+dy, 0x00FFFFFF)
			drawTextTo(memColor, font, text, x+dx, y+dy, colEdge)
		}
	}
	drawTextTo(memMask, font, text, x, y, 0x00FFFFFF)
	drawTextTo(memColor, font, text, x, y, color)
}

// bloodIconSize 返回这一行血脉图标的绘制尺寸:名字行用大图标,列表行用小图标。
func bloodIconSize(ln textLine) (int32, int32) {
	if ln.Name {
		return scaled(34), scaled(39)
	}
	return scaled(18), scaled(21)
}

// shinyIconSize 返回异色图标的绘制尺寸:名字行用大图标,列表行用小图标。
func shinyIconSize(ln textLine) (int32, int32) {
	if ln.Name {
		return scaled(34), scaled(26)
	}
	return scaled(18), scaled(14)
}

// drawIcon 把血脉图标合成到当前 DIB(颜色 + 不透明 mask)。
func drawIcon(x, y int32, id uint32, w, h int32) {
	drawImageIcon(x, y, bloodIcon(id), w, h)
}

// drawShinyIcon 把异色图标合成到当前 DIB。
func drawShinyIcon(x, y, w, h int32) {
	drawImageIcon(x, y, shinyIcon(), w, h)
}

func drawImageIcon(x, y int32, img image.Image, w, h int32) {
	if img == nil || dibColorBits == 0 || dibMaskBits == 0 {
		return
	}
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	cb := unsafe.Slice((*byte)(unsafe.Pointer(dibColorBits)), int(dibW*dibH*4))
	mb := unsafe.Slice((*byte)(unsafe.Pointer(dibMaskBits)), int(dibW*dibH*4))
	for ty := int32(0); ty < h; ty++ {
		py := y + ty
		if py < 0 || py >= dibH {
			continue
		}
		sy := b.Min.Y + int(int64(ty)*int64(sh)/int64(h))
		for tx := int32(0); tx < w; tx++ {
			px := x + tx
			if px < 0 || px >= dibW {
				continue
			}
			sx := b.Min.X + int(int64(tx)*int64(sw)/int64(w))
			c := color.NRGBAModel.Convert(img.At(sx, sy)).(color.NRGBA)
			if c.A == 0 {
				continue
			}
			o := int(py*dibW+px) * 4
			a := uint32(c.A)
			inv := 255 - a
			cb[o] = byte((uint32(c.B)*a + uint32(cb[o])*inv) / 255)
			cb[o+1] = byte((uint32(c.G)*a + uint32(cb[o+1])*inv) / 255)
			cb[o+2] = byte((uint32(c.R)*a + uint32(cb[o+2])*inv) / 255)
			if byte(a) > mb[o] {
				mb[o] = byte(a)
				mb[o+1] = byte(a)
				mb[o+2] = byte(a)
			}
		}
	}
}

// applyVisibility 同步窗口显隐,返回这一帧是否要绘制。
func applyVisibility() bool {
	want := windowVisible()
	// 闲时隐藏:没有数据显示时,即使没手动「停止显示」也不让窗口挡着。
	if want && cfg.IdleHide && idlePlaceholder() {
		want = false
	}
	if hMain != 0 && want != winVisible {
		if want {
			pShowWindow.Call(hMain, swShow)
		} else {
			pShowWindow.Call(hMain, swHide)
		}
		winVisible = want
		if want {
			trace("显示窗口")
		} else {
			trace("隐藏窗口")
		}
	}
	return want
}

// renderFrame 计算尺寸、把内容合成到窗口(背景 20% 黑)。
func renderFrame(hwnd uintptr) {
	now := time.Now()
	if !applyVisibility() {
		return
	}
	ensureFonts()
	lines, bg := snapshot(now)

	padX, padTop := scaled(basePadX), scaled(basePadTop)
	lineName, lineBody, lineHint := scaled(baseLineName), scaled(baseLineBody), scaled(baseLineHint)
	lineSmall := scaled(baseLineSmall)
	gapEntry := scaled(baseGapEntry)

	// 量尺寸
	screen, _, _ := pGetDC.Call(0)
	w := int32(0)
	for _, ln := range lines {
		font := fontBody
		if ln.Name {
			font = fontName
		} else if ln.Small {
			font = fontSmall
		}
		var tw int32
		if len(ln.Parts) > 0 {
			for _, p := range ln.Parts {
				tw += textWidthOf(screen, font, p.Text)
			}
		} else {
			tw = textWidthOf(screen, font, ln.Text)
		}
		gap := scaled(8)
		if !ln.Name {
			gap = scaled(6)
		}
		if ln.Shiny {
			iw, _ := shinyIconSize(ln)
			tw += gap + iw
		} else if ln.Blood != 0 && bloodIcon(ln.Blood) != nil {
			iw, _ := bloodIconSize(ln)
			tw += gap + iw
		}
		if ln.Tail != "" {
			tw += gap + textWidthOf(screen, font, ln.Tail)
		}
		if ln.IndentBy != "" {
			// 缩进部分也要算进窗口宽度(旧版漏了,长缩进行可能被算窄)。
			tw += textWidthOf(screen, fontBody, ln.IndentBy)
		}
		if tw > w {
			w = tw
		}
	}
	for _, t := range hintLines {
		if tw := textWidthOf(screen, fontHint, t); tw > w {
			w = tw
		}
	}
	pReleaseDC.Call(0, screen)

	hh := padTop + lineHint*int32(len(hintLines)) + scaled(10)
	for _, ln := range lines {
		switch {
		case ln.Gap:
			hh += gapEntry
		case ln.Name:
			hh += lineName
		case ln.Small:
			hh += lineSmall
		default:
			hh += lineBody
		}
	}
	w += padX*2 + scaled(6) + scaled(4) // 描边留 2px
	if w < scaled(baseWidth) {
		w = scaled(baseWidth)
	}

	// 位置:贴右边、垂直居中
	screenW, screenH := int32(1920), int32(1080)
	if v, _, _ := pGetSystemMetrics.Call(smCXScreen); v != 0 {
		screenW = int32(v)
	}
	if v, _, _ := pGetSystemMetrics.Call(smCYScreen); v != 0 {
		screenH = int32(v)
	}
	x, y := windowPos(cfg.Pos, screenW, screenH, w, hh)

	var r rect
	pGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&r)))
	// 位置或尺寸任一变化都要重新摆窗口(改托盘里的「位置」时尺寸可能不变)。
	if r.L != x || r.T != y || (r.R-r.L) != w || (r.B-r.T) != hh {
		pSetWindowPos.Call(hwnd, uintptr(hwndTopmost), uintptr(int32u(x)), uintptr(int32u(y)),
			uintptr(w), uintptr(hh), uintptr(swpNoActivate))
	}

	if !ensureDIB(w, hh) {
		return
	}
	// 两个 DIB 都先刷黑
	black, _, _ := pCreateSolidBrush.Call(0)
	var rc = rect{0, 0, w, hh}
	pFillRect.Call(memColor, uintptr(unsafe.Pointer(&rc)), black)
	pFillRect.Call(memMask, uintptr(unsafe.Pointer(&rc)), black)

	yy := padTop
	for _, ln := range lines {
		if ln.Gap {
			yy += gapEntry
			continue
		}
		font := fontBody
		color := uintptr(colText)
		step := lineBody
		if ln.Green {
			color = colGreen
		}
		if ln.Name {
			font = fontName
			color = colName
			step = lineName
		} else if ln.Small {
			font = fontSmall
			step = lineSmall
		}
		xx := padX
		if ln.IndentBy != "" {
			// 缩进要和标签(正文字体)对齐,不能用小字的宽度量。
			xx += textWidthOf(memColor, fontBody, ln.IndentBy)
		}
		gap := scaled(8)
		if !ln.Name {
			gap = scaled(6)
		}
		drawEnd := xx
		if len(ln.Parts) > 0 {
			// 分段绘制:指定技能用绿色,其余用行本身的颜色。
			for _, p := range ln.Parts {
				pc := color
				if p.Green {
					pc = colGreen
				}
				drawWithOutline(p.Text, drawEnd, yy, pc, font)
				drawEnd += textWidthOf(memColor, font, p.Text)
			}
		} else {
			drawWithOutline(ln.Text, xx, yy, color, font)
			drawEnd = xx + textWidthOf(memColor, font, ln.Text)
		}
		next := drawEnd + gap
		if ln.Shiny {
			iw, ih := shinyIconSize(ln)
			iy := yy - scaled(3)
			if !ln.Name {
				iy = yy - scaled(2)
			}
			drawShinyIcon(next, iy, iw, ih)
			next += iw + gap
		} else if ln.Blood != 0 && bloodIcon(ln.Blood) != nil {
			iw, ih := bloodIconSize(ln)
			iy := yy - scaled(6)
			if !ln.Name {
				iy = yy - scaled(2)
			}
			drawIcon(next, iy, ln.Blood, iw, ih)
			next += iw + gap
		}
		if ln.Tail != "" {
			drawWithOutline(ln.Tail, next, yy, colText, font)
		}
		yy += step
	}
	hy := hh - lineHint*int32(len(hintLines)) - scaled(3)
	for _, t := range hintLines {
		drawWithOutline(t, padX, hy, colDim, fontHint)
		hy += lineHint
	}
	pDeleteObject.Call(black)

	composeAndBlit(hwnd, x, y, w, hh, bg)
}

func int32u(v int32) uintptr { return uintptr(uint32(v)) }

// composeAndBlit 把 color/mask 合成成预乘 BGRA,再 UpdateLayeredWindow。
func composeAndBlit(hwnd uintptr, x, y, w, h int32, bg bgKind) {
	n := int(w * h)
	cb := unsafe.Slice((*byte)(unsafe.Pointer(dibColorBits)), n*4)
	mb := unsafe.Slice((*byte)(unsafe.Pointer(dibMaskBits)), n*4)
	bgA, pinkA := bgAlphas()
	for i := 0; i < n; i++ {
		o := i * 4
		// mask 灰度 = 文字覆盖度
		a := mb[o]
		if g := mb[o+1]; g > a {
			a = g
		}
		if b := mb[o+2]; b > a {
			a = b
		}
		if a < byte(bgA) {
			switch bg {
			case bgKindPink:
				// 粉色背景(预乘):B=0xB4 G=0x69 R=0xFF
				al := pinkA
				cb[o] = byte(uint32(0xB4) * al / 255)
				cb[o+1] = byte(uint32(0x69) * al / 255)
				cb[o+2] = byte(uint32(0xFF) * al / 255)
				cb[o+3] = byte(al)
			case bgKindBlue:
				// 声音 ±100:蓝色 #5094F3 背景(预乘),B=0xF3 G=0x94 R=0x50
				al := pinkA
				cb[o] = byte(uint32(0xF3) * al / 255)
				cb[o+1] = byte(uint32(0x94) * al / 255)
				cb[o+2] = byte(uint32(0x50) * al / 255)
				cb[o+3] = byte(al)
			default:
				// 背景:半透明黑
				cb[o], cb[o+1], cb[o+2], cb[o+3] = 0, 0, 0, byte(bgA)
			}
			continue
		}
		// 文字:不透明(预乘 = 原色)
		cb[o+3] = 255
	}

	size := sizeT{w, h}
	ptDst := point{x, y}
	ptSrc := point{0, 0}
	blend := blendFunction{BlendOp: 0, BlendFlags: 0, SourceConstantAlpha: 255, AlphaFormat: 1}
	screen, _, _ := pGetDC.Call(0)
	pUpdateLayered.Call(hwnd, screen, uintptr(unsafe.Pointer(&ptDst)), uintptr(unsafe.Pointer(&size)),
		memColor, uintptr(unsafe.Pointer(&ptSrc)), 0, uintptr(unsafe.Pointer(&blend)), ulwAlpha)
	pReleaseDC.Call(0, screen)
}

func textWidthOf(hdc uintptr, font uintptr, s string) int32 {
	if s == "" || hdc == 0 {
		return 0
	}
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return 0
	}
	if font != 0 {
		pSelectObject.Call(hdc, font)
	}
	var sz sizeT
	pGetTextExtent.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.cx
}

// textExtent 量一段文字的宽高(用当前 DC 选中的字号)。
func textExtent(hdc, font uintptr, s string) (int32, int32) {
	if s == "" || hdc == 0 {
		return 0, 0
	}
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return 0, 0
	}
	if font != 0 {
		pSelectObject.Call(hdc, font)
	}
	var sz sizeT
	pGetTextExtent.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.cx, sz.cy
}

// ── 托盘 ─────────────────────────────────────────────────

func trayData(h uintptr) notifyIconData {
	var n notifyIconData
	n.cbSize = uint32(unsafe.Sizeof(n))
	n.hWnd = h
	n.uID = 1
	n.uFlags = nifMessage | nifIcon | nifTip
	n.uCallbackMessage = wmTray
	n.hIcon = trayIcon
	tip := syscall.StringToUTF16(appName + " v" + version + " · 右键菜单")
	copy(n.szTip[:], tip)
	return n
}

func loadTrayIcon() {
	dir, err := os.UserConfigDir()
	if err != nil {
		return
	}
	d := filepath.Join(dir, "roco-overlay")
	if os.MkdirAll(d, 0o755) != nil {
		return
	}
	p := filepath.Join(d, "appicon.ico")
	if os.WriteFile(p, iconBytes, 0o644) != nil {
		return
	}
	ptr := syscall.StringToUTF16Ptr(p)
	ic, _, _ := pLoadImageW.Call(0, uintptr(unsafe.Pointer(ptr)), imageIcon, 16, 16, lrLoadFromFile)
	trayIcon = ic
}

func addTray(h uintptr) {
	loadTrayIcon()
	if trayIcon == 0 {
		return
	}
	n := trayData(h)
	pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&n)))
}

func delTray(h uintptr) {
	n := trayData(h)
	pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&n)))
}

func menuText(s string) uintptr { return uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(s))) }

func showMenu(h uintptr) {
	menu, _, _ := pCreatePopupMenu.Call()
	first := "停止显示"
	if !winVisible {
		first = "恢复显示"
	}
	pAppendMenuW.Call(menu, mfString, idToggleWin, menuText(first))

	// 「声音体型阈值」子菜单:头/尾 2% 或 4%
	edgeSub, _, _ := pCreatePopupMenu.Call()
	for i, pct := range edgePercents {
		flags := uintptr(mfString)
		if cfg.EdgePct == pct {
			flags |= mfChecked
		}
		label := fmt.Sprintf("头/尾 %d%%", pct)
		if pct == 4 {
			label = "头/尾 4%（有生双牌蛋潜力）"
		}
		pAppendMenuW.Call(edgeSub, flags, uintptr(idEdgeBase+i), menuText(label))
	}
	pAppendMenuW.Call(menu, mfPopup, edgeSub, menuText("声音体型阈值"))

	// 「闲时隐藏窗口」子菜单:是/否
	idleSub, _, _ := pCreatePopupMenu.Call()
	for i, v := range idleOptions {
		flags := uintptr(mfString)
		if cfg.IdleHide == v {
			flags |= mfChecked
		}
		label := "否"
		if v {
			label = "是"
		}
		pAppendMenuW.Call(idleSub, flags, uintptr(idIdleBase+i), menuText(label))
	}
	pAppendMenuW.Call(menu, mfPopup, idleSub, menuText("闲时隐藏窗口"))

	// 「调整字体大小」子菜单:当前档位打勾
	sub, _, _ := pCreatePopupMenu.Call()
	for i, p := range fontPercents {
		flags := uintptr(mfString)
		if cfg.FontScale == p {
			flags |= mfChecked
		}
		pAppendMenuW.Call(sub, flags, uintptr(idFontBase+i), menuText(fmt.Sprintf("%d%%", p)))
	}
	pAppendMenuW.Call(menu, mfPopup, sub, menuText("调整字体大小"))

	// 「窗口位置」子菜单:上/下/左/右/中
	posSub, _, _ := pCreatePopupMenu.Call()
	for i, pos := range posOptions {
		flags := uintptr(mfString)
		if cfg.Pos == pos {
			flags |= mfChecked
		}
		pAppendMenuW.Call(posSub, flags, uintptr(idPosBase+i), menuText(posName(pos)))
	}
	pAppendMenuW.Call(menu, mfPopup, posSub, menuText("窗口位置"))

	// 「背景透明度」子菜单:0%..100%,10% 一档
	alphaSub, _, _ := pCreatePopupMenu.Call()
	for v := 0; v <= 100; v += 10 {
		flags := uintptr(mfString)
		if cfg.BgAlpha == v {
			flags |= mfChecked
		}
		label := fmt.Sprintf("%d%%", v)
		if v == 0 {
			label = "0%（不透明）"
		} else if v == 100 {
			label = "100%（全透明）"
		}
		pAppendMenuW.Call(alphaSub, flags, uintptr(idAlphaBase+v/10), menuText(label))
	}
	pAppendMenuW.Call(menu, mfPopup, alphaSub, menuText("背景透明度"))

	pAppendMenuW.Call(menu, mfSeparator, 0, 0)
	pAppendMenuW.Call(menu, mfString, idQuit, menuText("退出"))

	pSetForegroundWin.Call(h)
	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	cmd, _, _ := pTrackPopupMenu.Call(menu, uintptr(tpmReturn|tpmRightBtn|tpmNonotify),
		uintptr(pt.X), uintptr(pt.Y), 0, h, 0)
	pDestroyMenu.Call(menu)
	pPostMessageW.Call(h, wmNull, 0, 0)
	switch {
	case cmd == idToggleWin:
		if winVisible {
			// 「停止显示」:在点「恢复显示」之前不再自动出现
			stopDisplay()
		} else {
			// 「恢复显示」:立刻恢复显示
			resumeDisplay()
		}
		applyVisibility()
		renderFrame(hMain)
	case cmd == idQuit:
		pPostQuitMessage.Call(0)
	case cmd >= idFontBase && cmd < idFontBase+uintptr(len(fontPercents)):
		cfg.FontScale = fontPercents[cmd-idFontBase]
		saveSettings()
		// 正在显示就立刻按新字号重画;隐藏时不用管
		renderFrame(hMain)
	case cmd >= idPosBase && cmd < idPosBase+uintptr(len(posOptions)):
		cfg.Pos = posOptions[cmd-idPosBase]
		saveSettings()
		renderFrame(hMain)
	case cmd >= idIdleBase && cmd < idIdleBase+uintptr(len(idleOptions)):
		cfg.IdleHide = idleOptions[cmd-idIdleBase]
		saveSettings()
		applyVisibility()
		renderFrame(hMain)
	case cmd >= idEdgeBase && cmd < idEdgeBase+uintptr(len(edgePercents)):
		cfg.EdgePct = edgePercents[cmd-idEdgeBase]
		saveSettings()
		renderFrame(hMain)
	case cmd >= idAlphaBase && cmd <= idAlphaBase+10:
		cfg.BgAlpha = int(cmd-idAlphaBase) * 10
		if cfg.BgAlpha > 100 {
			cfg.BgAlpha = 100
		}
		saveSettings()
		renderFrame(hMain)
	}
}

// ── 窗口 ─────────────────────────────────────────────────

func runWindow() {
	runtime.LockOSThread()
	hInst, _, _ := pGetModuleHandleW.Call(0)

	cls, _ := syscall.UTF16PtrFromString("RocoOverlayWindow")
	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: cls,
	}
	if r, _, e := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		trace("RegisterClassEx 失败: %v", e)
	}

	// 托盘用独立的隐藏窗口(悬浮窗带 NOACTIVATE,不适合弹菜单)
	tcls, _ := syscall.UTF16PtrFromString("RocoOverlayTray")
	twc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   trayProc,
		hInstance:     hInst,
		lpszClassName: tcls,
	}
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&twc)))
	tw, _, _ := pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(tcls)), 0, 0, 0, 0, 0, 0, 0, 0, hInst, 0)
	hTrayWnd = tw
	if tw != 0 {
		addTray(tw)
		defer delTray(tw)
	}

	screenW := int32(1920)
	if v, _, _ := pGetSystemMetrics.Call(smCXScreen); v != 0 {
		screenW = int32(v)
	}
	x := screenW - 320
	if x < 0 {
		x = 0
	}

	style := uintptr(wsPopup)
	exStyle := uintptr(wsExTopmost | wsExTransparent | wsExToolWindow | wsExLayered | wsExNoActivate)
	title, _ := syscall.UTF16PtrFromString(appName + " v" + version)
	h, _, callErr := pCreateWindowExW.Call(exStyle, uintptr(unsafe.Pointer(cls)),
		uintptr(unsafe.Pointer(title)), style,
		uintptr(x), 60, 300, 200, 0, 0, hInst, 0)
	if h == 0 {
		trace("CreateWindowEx 失败: %v", callErr)
		fatalWindow(appName+" 启动失败", fmt.Sprintf("CreateWindowEx 失败: %v", callErr))
		return
	}
	trace("主窗口创建成功 hwnd=%d", h)
	winVisible = true
	pShowWindow.Call(h, swShow)
	trace("窗口已显示")
	renderFrame(h)

	var m msgT
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func fatalWindow(title, text string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
	syscall.Exit(1)
}

// ── 单实例 ───────────────────────────────────────────────

const errorAlreadyExists = 183

var mutexHandle uintptr

// SingleInstanceOK 尝试占坑;返回 false 表示已经有一个在运行。
func SingleInstanceOK() bool {
	for _, name := range []string{`Global\rocom-overlay-single`, `Local\rocom-overlay-single`} {
		ptr, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		pSetLastError.Call(0)
		h, _, callErr := pCreateMutexW.Call(0, 1, uintptr(unsafe.Pointer(ptr)))
		if h == 0 {
			continue
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
			return false
		}
		mutexHandle = h
		return true
	}
	return true
}

var _ = log.Printf
