//go:build windows || linux

package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

func command(name string, args ...string) error { return commandInput("", name, args...) }

func commandInput(input, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(input)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}
