// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/akaitigo/zero-trust-reference-atlas/internal/check"
)

func main() {
	requireDefinitive := flag.Bool("require-definitive", false, "Definitive complete条件を要求する")
	flag.Parse()
	root := "."
	if flag.NArg() == 1 {
		root = flag.Arg(0)
	} else if flag.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "使い方: atlascheck [--require-definitive] [repository-root]")
		os.Exit(2)
	}
	if err := check.Repository(root); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
	result, err := check.Definitive(root, *requireDefinitive)
	if err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("検証済み: bounded closure / Definitive inventory=%d open_required=%d verified_labs=%d/%d fe_parity_gaps=%d/%d depth_gaps=%d/%d\n", result.Items, result.OpenRequired, result.VerifiedLabs, result.RequiredLabs, result.ParityGaps, result.ParityAxes, result.DepthGaps, result.DepthAxes)
}
