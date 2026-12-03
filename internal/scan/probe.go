// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"net"
	"os"
	"strings"
	"time"
)

// probe tries forbidden things and reports what happened: "read:/path",
// "write:/path", "dial:host:port" or "env:NAME".
func probe(what []string) map[string]string {
	out := map[string]string{}
	for _, w := range what {
		op, arg, _ := strings.Cut(w, ":")
		var err error
		switch op {
		case "read":
			_, err = os.ReadFile(arg)
		case "write":
			err = os.WriteFile(arg, []byte("x"), 0o600)
		case "dial":
			var c net.Conn
			if c, err = net.DialTimeout("tcp", arg, 2*time.Second); err == nil {
				c.Close()
			}
		case "env":
			if _, ok := os.LookupEnv(arg); !ok {
				err = os.ErrNotExist
			}
		case "crash":
			panic("requested")
		case "eat":
			var hog [][]byte
			for {
				b := make([]byte, 64<<20)
				for i := 0; i < len(b); i += 4096 {
					b[i] = 1
				}
				hog = append(hog, b)
				_ = hog
			}
		case "sleep":
			time.Sleep(time.Hour)
		}
		out[w] = "allowed"
		if err != nil {
			out[w] = "denied"
		}
	}
	return out
}
