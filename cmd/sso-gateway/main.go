package main

import (
	"fmt"
	"os"

	"github.com/prataE/edge-sso-gateway/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
