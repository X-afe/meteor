// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"os"

	"github.com/X-afe/meteor/orchestrator/internal/cli"
)

const version = "0.1.0-dev"

func main() {
	if err := cli.NewRootCmd(version).Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "meteor: %v\n", err)
		os.Exit(1)
	}
}
