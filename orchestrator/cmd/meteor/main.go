// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"os"
)

const version = "0.1.0-dev"

func usage() {
	fmt.Fprintf(os.Stderr, `METEOR - Cyber Range Orchestrator-as-Code (v%s)

Usage:
  meteor <command> [flags]

Commands:
  image      Prepare immutable golden base images (~/.meteor/images/)
  init       Initialize local METEOR workspace and state store
  apply      Deploy isolated lab topology, PKI, and provisions
  load       Execute an attack scenario on an active range
  stop       Pause running range VMs cleanly
  destroy    Tear down range VMs, overlays, networks, and ephemeral PKI
  version    Print version information
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("meteor %s\n", version)
	case "help", "--help", "-h":
		usage()
	case "image", "init", "apply", "load", "stop", "destroy":
		fmt.Fprintf(os.Stderr, "meteor: subcommand %q is scaffolded for v0.1 implementation\n", os.Args[1])
		os.Exit(2)
	default:
		fmt.Fprintf(os.Stderr, "meteor: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}
