//go:build !windows

package main

import (
	"fmt"
	"os"
)

// SingleInstanceOK 非 Windows 平台不限制。
func SingleInstanceOK() bool { return true }

func runWindow() {
	fmt.Println("roco-overlay 只支持 Windows(需要 Npcap)")
	os.Exit(1)
}

func fatalWindow(title, text string) {
	fmt.Printf("%s: %s\n", title, text)
	os.Exit(1)
}
