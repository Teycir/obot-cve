package main

import (
	"fmt"
	"net"
)

func main() {
	for _, s := range []string{"100.64.0.1", "100.127.255.254", "100.100.100.200", "10.0.0.1", "100.63.0.1", "100.128.0.1"} {
		ip := net.ParseIP(s)
		fmt.Printf("%-16s IsPrivate=%-5v IsLoopback=%-5v IsLinkLocal=%-5v IsUnspecified=%v\n",
			s, ip.IsPrivate(), ip.IsLoopback(), ip.IsLinkLocalUnicast(), ip.IsUnspecified())
	}
}
