// Command lumi-updatesign signs a desktop update manifest for release CI.
//
// Usage: LUMI_UPDATE_KEY=<base64 seed> lumi-updatesign manifest.json envelope.json
// The output is verified with the public key compiled into the app, so a wrong
// or rotated secret fails the release instead of shipping unusable updates.
package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"nexa-core/internal/updatesig"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lumi-updatesign:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: lumi-updatesign manifest.json envelope.json")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("LUMI_UPDATE_KEY")))
	if err != nil {
		return fmt.Errorf("LUMI_UPDATE_KEY is not base64")
	}
	manifest, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	envelope, err := updatesig.Sign(manifest, seed)
	if err != nil {
		return fmt.Errorf("invalid LUMI_UPDATE_KEY")
	}
	if _, err := updatesig.Verify(envelope); err != nil {
		return fmt.Errorf("signed manifest does not verify with the app's public key: %w", err)
	}
	return os.WriteFile(os.Args[2], envelope, 0o644)
}
