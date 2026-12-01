//go:build linkcheck

package main

import (
	"fmt"

	_ "ocisync/internal/linkcheck"
)

func main() { fmt.Println("linked") }
