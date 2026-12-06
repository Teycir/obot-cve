package safehttp

// Reproduces: SafeHTTP allows RFC 6598 shared address space (100.64.0.0/10)
// even with BlockPrivateIP/BlockLoopback/BlockLinkLocal all enabled.
// Drop into pkg/safehttp/ and run: go test -run TestCGNATBypass -v ./pkg/safehttp

import (
	"context"
	"testing"
)

func TestCGNATBypass(t *testing.T) {
	opts := Options{BlockLoopback: true, BlockPrivateIP: true, BlockLinkLocal: true}
	cases := []struct{ url string; wantBlocked bool }{
		{"http://100.64.0.1/", false},           // CGNAT / Tailscale range -> allowed (BUG)
		{"http://100.127.255.254/", false},      // top of 100.64/10 -> allowed (BUG)
		{"http://10.0.0.1/", true},              // RFC1918 control -> blocked
		{"http://100.100.100.200/", true},       // Alibaba metadata control -> blocked
	}
	for _, c := range cases {
		err := ValidateURL(context.Background(), c.url, opts)
		t.Logf("%-28s err=%v", c.url, err)
		if c.wantBlocked && err == nil {
			t.Errorf("expected %s to be blocked", c.url)
		}
		if !c.wantBlocked && err != nil {
			t.Errorf("expected %s to be allowed (bug not reproduced): %v", c.url, err)
		}
	}
}
