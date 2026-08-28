// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"github.com/akaitigo/zero-trust-reference-atlas/internal/check"
)

func main() {
	root := "."
	if len(os.Args) == 2 {
		root = os.Args[1]
	} else if len(os.Args) > 2 {
		fmt.Fprintln(os.Stderr, "使い方: atlascheck [repository-root]")
		os.Exit(2)
	}
	if err := check.Repository(root); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("検証済み: Coverage / Claim / Evidence closure")
}
