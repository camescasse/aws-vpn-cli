package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/camescasse/aws-vpn-cli/internal/updater"
	"github.com/camescasse/aws-vpn-cli/internal/version"
)

var (
	newUpdaterFn     = updater.New
	selfExecutableFn = resolveSelfBinary
)

func (e *cliEnv) runUpdate(args []string) error {
	fs := e.newFlagSet("update", "Usage: aws-vpn-cli update [--check]")
	checkOnly := fs.Bool("check", false, "check for updates without downloading or replacing the binary")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}

	u := newUpdaterFn(version.Version)
	release, available, err := u.Check(e.ctx)
	if err != nil {
		return fmt.Errorf("check for updates: %w", err)
	}

	if !available {
		fmt.Fprintf(e.stdout, "aws-vpn-cli is already up to date (current: %s, latest: %s).\n",
			version.Version, release.TagName)
		return nil
	}

	if *checkOnly {
		fmt.Fprintf(e.stdout, "Update available: %s -> %s\n", version.Version, release.TagName)
		if release.HTMLURL != "" {
			fmt.Fprintf(e.stdout, "Release: %s\n", release.HTMLURL)
		}
		return nil
	}

	targetPath, err := selfExecutableFn()
	if err != nil {
		return err
	}

	fmt.Fprintf(e.stdout, "Updating aws-vpn-cli: %s -> %s (%s)\n",
		version.Version, release.TagName, u.AssetName(release.TagName))
	fmt.Fprintf(e.stdout, "Downloading, verifying SHA-256 checksum, and replacing %s...\n", targetPath)

	if err := u.Apply(e.ctx, release, targetPath); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("permission denied replacing %s (re-run with sudo): %w", targetPath, err)
		}
		return fmt.Errorf("apply update: %w", err)
	}

	fmt.Fprintf(e.stdout, "Successfully updated aws-vpn-cli to %s.\n", release.TagName)
	if runtime.GOOS == "darwin" {
		fmt.Fprintln(e.stdout, "Restart the background daemon to run the new version:")
		fmt.Fprintln(e.stdout, "  sudo launchctl kickstart -k system/dev.awsvpncli.daemon")
	} else {
		fmt.Fprintln(e.stdout, "Restart the background daemon to run the new version:")
		fmt.Fprintln(e.stdout, "  sudo systemctl restart aws-vpn-cli.service")
	}
	return nil
}

func resolveSelfBinary() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("determine current executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}
