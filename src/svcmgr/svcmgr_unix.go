//go:build !windows

package svcmgr

import (
	"os"
	"os/exec"
	"os/user"
	"strings"
)

func isServiceAdministrator() bool { return os.Geteuid() == 0 }
func serviceUID() int              { return os.Getuid() }

func canEscalateService() bool {
	if exec.Command("sudo", "-n", "true").Run() == nil {
		return true
	}
	current, err := user.Current()
	if err != nil {
		return false
	}
	groups, err := current.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range groups {
		group, err := user.LookupGroupId(gid)
		if err != nil {
			continue
		}
		if strings.EqualFold(group.Name, "sudo") || strings.EqualFold(group.Name, "wheel") || strings.EqualFold(group.Name, "admin") {
			return true
		}
	}
	return false
}

func execServiceElevated(args []string) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	var lastErr error
	if sudo, err := exec.LookPath("sudo"); err == nil {
		command := exec.Command(sudo, append([]string{"--", binary}, args...)...)
		command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
		lastErr = command.Run()
		if lastErr == nil {
			return nil
		}
	}
	if doas, err := exec.LookPath("doas"); err == nil {
		command := exec.Command(doas, append([]string{binary}, args...)...)
		command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
		lastErr = command.Run()
		if lastErr == nil {
			return nil
		}
	}
	command := exec.Command("su", "-c", shellJoin(append([]string{binary}, args...)))
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := command.Run(); err == nil {
		return nil
	} else if lastErr != nil {
		return lastErr
	} else {
		return err
	}
}

func shellJoin(args []string) string {
	for index, arg := range args {
		args[index] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(args, " ")
}
