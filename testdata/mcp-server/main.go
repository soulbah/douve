// This command is a synthetic, deliberately unprotected test fixture.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/soulbah/douve/internal/testserver"
)

func main() {
	if err := testserver.Run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "synthetic server stopped")
		os.Exit(1)
	}
}
