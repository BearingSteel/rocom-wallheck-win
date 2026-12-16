module rocomsniff/overlay

go 1.27.3

require rocomsniff v0.0.0

require (
	github.com/google/gopacket v1.1.19
	github.com/whoisnian/rocom-parse v0.1.3
)

require (
	golang.org/x/net v0.59.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace rocomsniff => ../rocom-sniff
