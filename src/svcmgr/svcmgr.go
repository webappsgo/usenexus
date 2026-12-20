package svcmgr

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/paths"
	serverruntime "github.com/webappsgo/usenexus/src/runtime"
)

type serviceManager struct {
	name       string
	unit       string
	init       string
	user       bool
	serviceDir string
	scanDir    string
	pidFile    string
}

const servicePIDFile = "/var/run/webappsgo/usenexus/usenexus.pid"

// Help prints detected service-manager status and available operations.
func Help() error { return serviceHelp() }

// Run performs one service-manager operation.
func Run(operation string) error { return runServiceCommand(operation) }

// Installed reports whether the detected service manager has an installed service.
func Installed() (bool, error) {
	manager, err := detectServiceManager()
	if err != nil {
		return false, err
	}
	return serviceInstalled(manager), nil
}

// ValidatePlatform reports whether the platform has a supported service manager.
func ValidatePlatform(osName string) error {
	_, err := detectServiceManagerFor(osName, true, os.Getenv("HOME"))
	return err
}

func detectServiceManager() (serviceManager, error) {
	manager, err := detectServiceManagerFor(runtime.GOOS, isServiceAdministrator(), os.Getenv("HOME"))
	if err == nil && (manager.init == "openrc" || manager.init == "sysv" || manager.init == "rc.d") {
		manager.pidFile = servicePIDFile
	}
	return manager, err
}

func detectServiceManagerFor(osName string, elevated bool, home string) (serviceManager, error) {
	manager := serviceManager{name: "usenexus"}
	switch osName {
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			manager.init = "systemd"
			if elevated {
				manager.unit = "/etc/systemd/system/usenexus.service"
			} else {
				manager.user, manager.unit = true, filepath.Join(home, ".config/systemd/user/usenexus.service")
			}
			return manager, nil
		}
		if _, err := os.Stat("/sbin/openrc-run"); err == nil {
			if _, runErr := os.Stat("/run/openrc"); runErr == nil {
				if !elevated {
					return manager, errors.New("OpenRC does not provide a per-user service manager")
				}
				manager.init, manager.unit = "openrc", "/etc/init.d/usenexus"
				return manager, nil
			}
		}
		if _, err := os.Stat("/etc/runit"); err == nil || commandExists("sv") {
			if !elevated {
				return manager, errors.New("runit service installation requires root privileges")
			}
			serviceLinkDir := "/etc/service"
			if _, err := os.Stat("/var/service"); err == nil {
				serviceLinkDir = "/var/service"
			}
			manager.init, manager.serviceDir, manager.unit = "runit", "/etc/sv/usenexus", filepath.Join(serviceLinkDir, "usenexus")
			return manager, nil
		}
		if commandExists("s6-svc") && s6ScanDirectory() != "" {
			if !elevated {
				return manager, errors.New("s6 service installation requires root privileges")
			}
			manager.init, manager.serviceDir, manager.scanDir = "s6", "/etc/s6/sv/usenexus", s6ScanDirectory()
			manager.unit = manager.serviceDir
			return manager, nil
		}
		if _, err := os.Stat("/etc/init.d"); err == nil {
			if !isSysVRunning() || (!commandWorks("update-rc.d", "--help") && !commandWorks("chkconfig", "--help")) {
				break
			}
			if !elevated {
				return manager, errors.New("SysVinit service installation requires root privileges")
			}
			manager.init, manager.unit = "sysv", "/etc/init.d/usenexus"
			return manager, nil
		}
	case "darwin":
		if elevated {
			manager.init, manager.unit = "launchd", "/Library/LaunchDaemons/io.github.webappsgo.usenexus.plist"
		} else {
			manager.init, manager.user, manager.unit = "launchd", true, filepath.Join(home, "Library/LaunchAgents/io.github.webappsgo.usenexus.plist")
		}
		return manager, nil
	case "freebsd":
		if !elevated {
			return manager, errors.New("FreeBSD rc.d service installation requires root privileges")
		}
		manager.init, manager.unit = "rc.d", "/usr/local/etc/rc.d/usenexus"
		return manager, nil
	case "windows":
		if !elevated {
			return manager, errors.New("windows service installation requires administrator privileges")
		}
		manager.init, manager.unit = "windows", "usenexus"
		return manager, nil
	}
	return serviceManager{}, fmt.Errorf("unsupported init system on %s", osName)
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func commandWorks(name string, args ...string) bool {
	if !commandExists(name) {
		return false
	}
	return exec.Command(name, args...).Run() == nil
}

func isSysVRunning() bool {
	path, err := os.Readlink("/proc/1/exe")
	if err == nil {
		base := filepath.Base(path)
		return strings.Contains(base, "init") || base == "runit-init"
	}
	data, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return false
	}
	base := strings.TrimSpace(string(data))
	return base == "init" || base == "runit-init"
}

func s6ScanDirectory() string {
	entries, err := os.ReadDir("/proc")
	if err == nil {
		for _, entry := range entries {
			if _, parseErr := fmt.Sscanf(entry.Name(), "%d", new(int)); parseErr != nil {
				continue
			}
			commandLine, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
			if readErr != nil || !strings.Contains(string(commandLine), "s6-svscan") {
				continue
			}
			fields := strings.Split(string(commandLine), "\x00")
			for index, field := range fields {
				if strings.Contains(field, "s6-svscan") && index+1 < len(fields) && strings.HasPrefix(fields[index+1], "/") {
					return fields[index+1]
				}
			}
		}
	}
	if _, err := os.Stat("/run/service"); err == nil {
		return "/run/service"
	}
	return ""
}

func serviceHelp() error {
	manager, err := detectServiceManager()
	if err != nil {
		fmt.Printf("Service management commands (status: unsupported: %v):\n", err)
	} else {
		fmt.Printf("Service management commands (init: %s, status: ", manager.init)
		if serviceInstalled(manager) {
			fmt.Printf("%s):\n", serviceStatus(manager))
		} else {
			fmt.Println("not installed):")
		}
	}
	fmt.Println("  start      Start the service")
	fmt.Println("  stop       Stop the service")
	fmt.Println("  restart    Restart the service")
	fmt.Println("  reload     Reload configuration without restart")
	fmt.Println("  --install  Install, enable, and start the service")
	fmt.Println("  --disable  Stop and disable the service, preserving files and data")
	fmt.Println("  --uninstall Stop, disable, and remove the service and its data (keeps the binary)")
	if manager, err := detectServiceManager(); err == nil {
		fmt.Println("\nCurrent status:")
		fmt.Printf("  Service:    %s\n", yesNo(serviceInstalled(manager), "installed", "not installed"))
		fmt.Printf("  State:      %s\n", serviceState(manager))
		fmt.Printf("  Auto-start: %s\n", yesNo(serviceEnabled(manager), "enabled", "disabled"))
		if pid := servicePID(manager); pid != "" {
			fmt.Printf("  PID:        %s\n", pid)
		}
	}
	return nil
}

func yesNo(value bool, yes, no string) string {
	if value {
		return yes
	}
	return no
}

func serviceState(manager serviceManager) string {
	if !serviceInstalled(manager) {
		return "not installed"
	}
	if serviceStatusIsRunning(serviceStatus(manager)) || servicePID(manager) != "" {
		return "running"
	}
	if !serviceEnabled(manager) {
		return "disabled"
	}
	return "stopped"
}

func serviceStatusIsRunning(value string) bool {
	state := strings.ToLower(strings.TrimSpace(value))
	return state == "active" || strings.HasPrefix(state, "active (") || strings.Contains(state, "running") || state == "started" || strings.HasPrefix(state, "started ") || strings.HasPrefix(state, "up (") || strings.HasPrefix(state, "run:")
}

func runServiceCommand(operation string) error {
	operation = normalizeServiceOperation(operation)
	if operation == "help" {
		return serviceHelp()
	}
	allowed := map[string]bool{"install": true, "start": true, "stop": true, "restart": true, "reload": true, "disable": true, "uninstall": true}
	if !allowed[operation] {
		return fmt.Errorf("unknown service operation %q; use --service --help", operation)
	}
	if operation == "install" && !isServiceAdministrator() && canEscalateService() {
		return execServiceElevated(os.Args[1:])
	}
	manager, err := detectServiceManager()
	if err != nil {
		return err
	}
	if operation == "install" {
		resolved, err := servicePaths(manager)
		if err != nil {
			return err
		}
		if !manager.user && manager.init != "windows" {
			if _, err := serverruntime.PrepareServiceInstall(serverruntime.Options{ConfigDir: resolved.Config, DataDir: resolved.Data, DatabasePath: resolved.DB, SpoolDir: resolved.Spool, CacheDir: resolved.Cache, LogDir: resolved.Logs, BackupDir: resolved.Backup}); err != nil {
				return err
			}
		}
		if err := installService(manager); err != nil {
			return err
		}
		if err := serviceAction(manager, "enable"); err != nil {
			return err
		}
		return serviceAction(manager, "start")
	}
	if !serviceInstalled(manager) {
		return errors.New("service is not installed; run --service --install")
	}
	switch operation {
	case "uninstall":
		if !manager.user && !isServiceAdministrator() {
			return errors.New("service uninstall requires root privileges")
		}
		if err := confirmServiceUninstall(os.Stdin, os.Stdout); err != nil {
			return err
		}
		if serviceState(manager) == "running" {
			_ = serviceAction(manager, "stop")
		}
		if err := serviceAction(manager, "disable"); err != nil {
			return err
		}
		if manager.init == "windows" {
			if err := runServiceCmd("sc.exe", "delete", manager.name); err != nil {
				return err
			}
		} else if manager.init == "runit" || manager.init == "s6" {
			if err := os.RemoveAll(manager.serviceDir); err != nil {
				return err
			}
		} else if err := os.Remove(manager.unit); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if manager.pidFile != "" {
			if err := os.Remove(manager.pidFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if manager.init == "systemd" && !manager.user {
			if err := runServiceCmd("systemctl", "daemon-reload"); err != nil {
				return err
			}
		} else if manager.init == "systemd" && manager.user {
			if err := runServiceCmd("systemctl", "--user", "daemon-reload"); err != nil {
				return err
			}
		}
		resolved, err := servicePaths(manager)
		if err != nil {
			return err
		}
		for _, dir := range uniquePaths(resolved.Config, resolved.Data, resolved.Cache, resolved.Logs, resolved.Backup) {
			if err := safeRemovalPath(dir); err != nil {
				return err
			}
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("remove service data %s: %w", dir, err)
			}
		}
		if !manager.user {
			if err := serverruntime.RemoveServiceAccount(resolved.Config); err != nil {
				return err
			}
		}
		binary, _ := os.Executable()
		fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", binary)
		return nil
	case "disable":
		if serviceState(manager) == "running" {
			if err := serviceAction(manager, "stop"); err != nil {
				return err
			}
		}
		if err := serviceAction(manager, "disable"); err != nil {
			return err
		}
		return nil
	default:
		return serviceAction(manager, operation)
	}
}

func normalizeServiceOperation(operation string) string { return strings.TrimLeft(operation, "-") }

func safeRemovalPath(path string) error {
	clean := filepath.Clean(path)
	volumeRoot := filepath.VolumeName(clean) + string(filepath.Separator)
	if path == "" || !filepath.IsAbs(clean) || clean == volumeRoot || clean == "." {
		return fmt.Errorf("refusing unsafe service data removal path %q", path)
	}
	protectedPaths := []string{"/etc", "/var", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/home", "/root", "/Library", "/System", "/Applications"}
	if runtime.GOOS == "windows" {
		protectedPaths = append(protectedPaths, filepath.Join(volumeRoot, "Windows"), filepath.Join(volumeRoot, "Program Files"), filepath.Join(volumeRoot, "Program Files (x86)"), filepath.Join(volumeRoot, "ProgramData"))
	}
	for _, protected := range protectedPaths {
		matches := clean == protected
		if runtime.GOOS == "windows" {
			matches = strings.EqualFold(clean, protected)
		}
		if matches {
			return fmt.Errorf("refusing to remove protected system path %q", clean)
		}
	}
	return nil
}

func installService(manager serviceManager) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	if manager.init == "systemd" || manager.init == "systemd-user" {
		if err := os.MkdirAll(filepath.Dir(manager.unit), 0755); err != nil {
			return err
		}
		resolved, err := servicePaths(manager)
		if err != nil {
			return err
		}
		runtimeDir := filepath.Dir(servicePIDFile)
		if manager.user {
			runtimeDir = filepath.Join(resolved.Data, "run")
		}
		writable := uniquePaths(resolved.Config, resolved.Data, resolved.DB, resolved.Spool, resolved.Cache, resolved.Logs, resolved.Backup, runtimeDir, filepath.Dir(binary))
		if manager.user {
			for _, dir := range writable {
				if err := os.MkdirAll(dir, 0755); err != nil {
					return err
				}
			}
		}
		var writablePaths strings.Builder
		for _, dir := range writable {
			fmt.Fprintf(&writablePaths, "ReadWritePaths=-%s\n", systemdEscapePath(dir))
		}
		installTarget := "multi-user.target"
		unit := fmt.Sprintf("[Unit]\nDescription=usenexus service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=5\nStandardOutput=journal\nStandardError=journal\n", systemdEscapeCommand(serviceExecArgs(binary, resolved)...))
		if !manager.user {
			unit += "ProtectSystem=true\nProtectHome=yes\nPrivateTmp=yes\n"
			unit += "ExecStartPre=+/usr/bin/install -d -m 0755"
			for _, dir := range uniquePaths(resolved.Config, resolved.Data, resolved.DB, resolved.Spool, resolved.Cache, resolved.Logs, runtimeDir, resolved.Backup) {
				unit += " " + systemdEscapePath(dir)
			}
			unit += "\n" + writablePaths.String()
		}
		if manager.user {
			installTarget = "default.target"
		}
		content := unit + "\n[Install]\nWantedBy=" + installTarget + "\n"
		if err := os.WriteFile(manager.unit, []byte(content), 0644); err != nil {
			return fmt.Errorf("write systemd unit: %w", err)
		}
		args := []string{"daemon-reload"}
		if manager.user {
			args = []string{"--user", "daemon-reload"}
		}
		if err := runServiceCmd("systemctl", args...); err != nil {
			return err
		}
		args = []string{"enable", manager.name}
		if manager.user {
			args = []string{"--user", "enable", manager.name}
		}
		return runServiceCmd("systemctl", args...)
	}
	resolved, err := servicePaths(manager)
	if err != nil {
		return err
	}
	runtimeDir := filepath.Join(resolved.Data, "run")
	logFile := filepath.Join(resolved.Logs, "server.log")
	if manager.init == "openrc" {
		args := serviceExecArgs(binary, resolved)[1:]
		content := fmt.Sprintf("#!/sbin/openrc-run\nname=usenexus\ndescription=usenexus service\ncommand=%q\ncommand_args=%q\ncommand_background=true\npidfile=%q\noutput_log=%q\nerror_log=%q\n\ndepend() { need net; after firewall; use dns logger; }\n\nstart_pre() {\n checkpath -d -m 0755 %q\n checkpath -d -m 0755 -o usenexus:usenexus %q\n checkpath -d -m 0755 -o usenexus:usenexus %q\n checkpath -d -m 0755 %q\n}\n", binary, shellQuoteCommand(args), servicePIDFile, logFile, filepath.Join(resolved.Logs, "error.log"), filepath.Dir(runtimeDir), runtimeDir, resolved.Logs, filepath.Dir(servicePIDFile))
		if err := os.WriteFile(manager.unit, []byte(content), 0755); err != nil {
			return fmt.Errorf("write OpenRC service: %w", err)
		}
		return runServiceCmd("rc-update", "add", manager.name, "default")
	}
	if manager.init == "runit" {
		if err := os.MkdirAll(filepath.Join(manager.serviceDir, "log"), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(manager.serviceDir, "run"), []byte("#!/bin/sh\nexec "+shellQuoteCommand(serviceExecArgs(binary, resolved))+" 2>&1\n"), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(manager.serviceDir, "log/run"), []byte("#!/bin/sh\nexec svlogd -tt "+shellQuote(resolved.Logs)+"\n"), 0755); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(manager.unit), 0755); err != nil {
			return err
		}
		return ensureServiceSymlink(manager.serviceDir, manager.unit)
	}
	if manager.init == "s6" {
		if err := os.MkdirAll(filepath.Join(manager.serviceDir, "log"), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(manager.serviceDir, "run"), []byte("#!/bin/sh\nexec "+shellQuoteCommand(serviceExecArgs(binary, resolved))+" 2>&1\n"), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(manager.serviceDir, "log/run"), []byte("#!/bin/sh\nexec s6-log n10 s1000000 "+shellQuote(resolved.Logs)+"\n"), 0755); err != nil {
			return err
		}
		link := filepath.Join(manager.scanDir, manager.name)
		if err := ensureServiceSymlink(manager.serviceDir, link); err != nil {
			return err
		}
		return runServiceCmd("s6-svscanctl", "-a", manager.scanDir)
	}
	if manager.init == "sysv" {
		content := sysVTemplate(serviceExecArgs(binary, resolved), servicePIDFile, logFile)
		if err := os.WriteFile(manager.unit, []byte(content), 0755); err != nil {
			return err
		}
		if commandExists("update-rc.d") {
			return runServiceCmd("update-rc.d", manager.name, "defaults")
		}
		if err := runServiceCmd("chkconfig", "--add", manager.name); err != nil {
			return err
		}
		return runServiceCmd("chkconfig", manager.name, "on")
	}
	if manager.init == "rc.d" {
		if err := os.MkdirAll(filepath.Dir(manager.unit), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(manager.unit, []byte(rcDTemplate(serviceExecArgs(binary, resolved), filepath.Dir(servicePIDFile), resolved.Logs)), 0755); err != nil {
			return err
		}
		return nil
	}
	if manager.init == "launchd" {
		if err := os.MkdirAll(filepath.Dir(manager.unit), 0755); err != nil {
			return err
		}
		if err := os.MkdirAll(resolved.Logs, 0755); err != nil {
			return err
		}
		plist := launchdTemplate(serviceExecArgs(binary, resolved), filepath.Join(resolved.Logs, "stdout.log"), filepath.Join(resolved.Logs, "stderr.log"))
		if err := os.WriteFile(manager.unit, []byte(plist), 0644); err != nil {
			return err
		}
		return serviceAction(manager, "enable")
	}
	if manager.init == "windows" {
		if serviceInstalled(manager) {
			return serviceAction(manager, "enable")
		}
		commandArgs := append(serviceExecArgs(binary, resolved), "--service-run")
		args := make([]string, 0, len(commandArgs))
		for _, arg := range commandArgs {
			args = append(args, windowsQuoteArg(arg))
		}
		if err := runServiceCmd("sc.exe", "create", manager.name, "binPath=", strings.Join(args, " "), "start=", "auto", "obj=", `NT SERVICE\usenexus`); err != nil {
			return err
		}
		for _, dir := range uniquePaths(resolved.Config, resolved.Data, resolved.Cache, resolved.Logs, resolved.Backup) {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return err
			}
			if err := runServiceCmd("icacls.exe", dir, "/grant", `NT SERVICE\usenexus:(OI)(CI)F`, "/T"); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("service template unavailable for %s", manager.init)
}

func systemdEscapePath(path string) string {
	return strings.ReplaceAll(path, " ", "\\x20")
}

func serviceExecArgs(binary string, resolved paths.Paths) []string {
	return []string{binary, "--config=" + resolved.Config, "--data=" + resolved.Data, "--cache=" + resolved.Cache, "--log=" + resolved.Logs, "--backup=" + resolved.Backup}
}

func servicePaths(manager serviceManager) (paths.Paths, error) {
	if manager.init != "windows" {
		return paths.Validate(paths.Resolve())
	}
	base := os.Getenv("ProgramData")
	if base == "" {
		base = filepath.Join(string(filepath.Separator), "ProgramData")
	}
	base = filepath.Join(base, "webappsgo", "usenexus")
	data := filepath.Join(base, "data")
	return paths.Validate(paths.Paths{Config: filepath.Join(base, "config"), Data: data, DB: filepath.Join(data, "db"), Spool: filepath.Join(data, "spool"), Cache: filepath.Join(base, "cache"), Logs: filepath.Join(base, "logs"), Backup: filepath.Join(base, "backups")})
}

func systemdEscapeCommand(args ...string) string {
	escaped := make([]string, 0, len(args))
	for _, arg := range args {
		arg = strings.ReplaceAll(arg, `\`, `\\`)
		arg = strings.ReplaceAll(arg, `"`, `\"`)
		escaped = append(escaped, `"`+arg+`"`)
	}
	return strings.Join(escaped, " ")
}

func shellQuoteCommand(args []string) string {
	quoted := make([]string, 0, len(args))
	for _, arg := range args {
		quoted = append(quoted, shellQuote(arg))
	}
	return strings.Join(quoted, " ")
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func ensureServiceSymlink(target, link string) error {
	if existing, err := os.Readlink(link); err == nil {
		if existing == target {
			return nil
		}
		return fmt.Errorf("service link %s points to unexpected target %s", link, existing)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(target, link)
}

func windowsQuoteArg(value string) string {
	if !strings.ContainsAny(value, " \t\"") {
		return value
	}
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}

func sysVTemplate(command []string, pidfile, logfile string) string {
	return fmt.Sprintf(`#!/bin/sh
### BEGIN INIT INFO
# Provides:          usenexus
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: usenexus service
### END INIT INFO
NAME=usenexus
DAEMON=%s
DAEMON_USER=usenexus
PIDFILE=%s
LOGFILE=%s
case "$1" in
 start)
   mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$PIDFILE")"
   chown -R "$DAEMON_USER:$DAEMON_USER" "$(dirname "$LOGFILE")"
   start-stop-daemon --start --quiet --background --make-pidfile --pidfile "$PIDFILE" --exec "$DAEMON" --no-close -- %s >> "$LOGFILE" 2>&1
   ;;
 stop)
   start-stop-daemon --stop --quiet --pidfile "$PIDFILE" --retry 30
   rm -f "$PIDFILE"
   ;;
 restart) "$0" stop; sleep 1; "$0" start ;;
 status)
   if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then echo "$NAME is running (pid $(cat "$PIDFILE"))"; else echo "$NAME is stopped"; exit 3; fi
   ;;
 *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 2 ;;
esac
exit 0
`, shellQuote(command[0]), shellQuote(pidfile), shellQuote(logfile), shellQuoteCommand(command[1:]))
}

func rcDTemplate(command []string, runtimeDir, logDir string) string {
	return fmt.Sprintf(`#!/bin/sh
# PROVIDE: usenexus
# REQUIRE: NETWORKING
# KEYWORD: shutdown
. /etc/rc.subr
name="usenexus"
rcvar="usenexus_enable"
pidfile=%q
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f %s"
start_precmd="usenexus_prestart"
usenexus_prestart() { install -d -m 0755 %q %q; }
load_rc_config $name
run_rc_command "$1"
`, filepath.Join(runtimeDir, "rcd.pid"), shellQuoteCommand(command), runtimeDir, logDir)
}

func launchdTemplate(command []string, stdout, stderr string) string {
	args := make([]string, 0, len(command))
	for _, arg := range command {
		args = append(args, "    <string>"+xmlEscape(arg)+"</string>\n")
	}
	return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>io.github.webappsgo.usenexus</string>\n<key>ProgramArguments</key><array>\n" + strings.Join(args, "") + "</array>\n<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n<key>StandardOutPath</key><string>" + xmlEscape(stdout) + "</string>\n<key>StandardErrorPath</key><string>" + xmlEscape(stderr) + "</string>\n</dict></plist>\n"
}

func xmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	return strings.ReplaceAll(value, `"`, "&quot;")
}

func serviceAction(manager serviceManager, action string) error {
	var cmd string
	var args []string
	switch manager.init {
	case "systemd":
		cmd, args = "systemctl", []string{action, manager.name}
		if manager.user {
			args = []string{"--user", action, manager.name}
		}
	case "launchd":
		if manager.user {
			domain := fmt.Sprintf("gui/%d", serviceUID())
			switch action {
			case "start":
				return runServiceCmd("launchctl", "bootstrap", domain, manager.unit)
			case "stop":
				return runServiceCmd("launchctl", "bootout", domain, manager.unit)
			case "disable":
				return runServiceCmd("launchctl", "disable", domain+"/io.github.webappsgo.usenexus")
			case "enable":
				return runServiceCmd("launchctl", "enable", domain+"/io.github.webappsgo.usenexus")
			case "restart":
				if err := runServiceCmd("launchctl", "bootout", domain, manager.unit); err != nil {
					return err
				}
				return runServiceCmd("launchctl", "bootstrap", domain, manager.unit)
			case "reload":
				return errors.New("launchd configuration reload requires restarting the service")
			}
		} else {
			switch action {
			case "start":
				return runServiceCmd("launchctl", "load", manager.unit)
			case "stop":
				return runServiceCmd("launchctl", "unload", manager.unit)
			case "disable":
				return runServiceCmd("launchctl", "disable", "system/io.github.webappsgo.usenexus")
			case "enable":
				return runServiceCmd("launchctl", "enable", "system/io.github.webappsgo.usenexus")
			case "restart":
				if err := runServiceCmd("launchctl", "unload", manager.unit); err != nil {
					return err
				}
				return runServiceCmd("launchctl", "load", manager.unit)
			case "reload":
				return errors.New("launchd configuration reload requires restarting the service")
			}
		}
	case "runit":
		path := manager.unit
		switch action {
		case "start", "enable":
			if err := ensureServiceSymlink(manager.serviceDir, path); err != nil {
				return err
			}
			if action == "enable" {
				return nil
			}
			return runServiceCmd("sv", "up", path)
		case "stop":
			if err := runServiceCmd("sv", "down", path); err != nil {
				return err
			}
			return nil
		case "disable":
			return os.Remove(path)
		case "restart":
			return runServiceCmd("sv", "restart", path)
		case "reload":
			return errors.New("runit does not support configuration reload without restarting the process")
		}
	case "s6":
		path := filepath.Join(manager.scanDir, manager.name)
		switch action {
		case "start", "enable":
			if err := ensureServiceSymlink(manager.serviceDir, path); err != nil {
				return err
			}
			if action == "enable" {
				return runServiceCmd("s6-svscanctl", "-a", manager.scanDir)
			}
			return runServiceCmd("s6-svc", "-u", path)
		case "stop":
			return runServiceCmd("s6-svc", "-d", path)
		case "restart":
			return runServiceCmd("s6-svc", "-r", path)
		case "reload":
			return errors.New("s6 does not support configuration reload without application HUP handling")
		case "disable":
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return runServiceCmd("s6-svscanctl", "-a", manager.scanDir)
		}
	case "sysv":
		if action == "enable" {
			if commandExists("update-rc.d") {
				return runServiceCmd("update-rc.d", manager.name, "defaults")
			}
			return runServiceCmd("chkconfig", manager.name, "on")
		}
		if action == "disable" {
			if commandExists("update-rc.d") {
				return runServiceCmd("update-rc.d", "-f", manager.name, "remove")
			}
			return runServiceCmd("chkconfig", manager.name, "off")
		}
		return runServiceCmd(manager.unit, action)
	case "rc.d":
		if action == "enable" {
			return runServiceCmd("sysrc", "usenexus_enable=YES")
		}
		if action == "disable" {
			return runServiceCmd("sysrc", "usenexus_enable=NO")
		}
		return runServiceCmd(manager.unit, action)
	case "windows":
		if action == "enable" {
			return runServiceCmd("sc.exe", "config", manager.name, "start=", "auto")
		}
		if action == "disable" {
			return runServiceCmd("sc.exe", "config", manager.name, "start=", "disabled")
		}
		if action == "reload" {
			return errors.New("windows service reload is unsupported")
		}
		if action == "restart" {
			if err := runServiceCmd("sc.exe", "stop", manager.name); err != nil {
				return err
			}
			return runServiceCmd("sc.exe", "start", manager.name)
		}
		return runServiceCmd("sc.exe", action, manager.name)
	default:
		switch action {
		case "enable":
			cmd, args = "rc-update", []string{"add", manager.name, "default"}
		case "disable":
			cmd, args = "rc-update", []string{"del", manager.name, "default"}
		default:
			cmd, args = "rc-service", []string{manager.name, action}
		}
	}
	return runServiceCmd(cmd, args...)
}

func runServiceCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func serviceInstalled(manager serviceManager) bool {
	if manager.init == "windows" {
		return exec.Command("sc.exe", "query", manager.name).Run() == nil
	}
	if manager.init == "runit" || manager.init == "s6" {
		_, err := os.Stat(manager.serviceDir)
		return err == nil
	}
	_, err := os.Stat(manager.unit)
	return err == nil
}

func serviceStatus(manager serviceManager) string {
	name, args := "systemctl", []string{"is-active", manager.name}
	if manager.init == "openrc" {
		name, args = "rc-service", []string{manager.name, "status"}
	} else if manager.init == "systemd" && manager.user {
		args = []string{"--user", "is-active", manager.name}
	} else if manager.init == "launchd" {
		name, args = "launchctl", []string{"list", "io.github.webappsgo.usenexus"}
	} else if manager.init == "windows" {
		name, args = "sc.exe", []string{"query", manager.name}
	} else if manager.init == "runit" {
		name, args = "sv", []string{"status", manager.unit}
	} else if manager.init == "s6" {
		name, args = "s6-svstat", []string{filepath.Join(manager.scanDir, manager.name)}
	} else if manager.init == "sysv" || manager.init == "rc.d" {
		return serviceCommandOutput(manager.unit, "status")
	}
	return serviceCommandOutput(name, args...)
}

func serviceEnabled(manager serviceManager) bool {
	var name string
	var args []string
	switch manager.init {
	case "systemd":
		name, args = "systemctl", []string{"is-enabled", manager.name}
		if manager.user {
			args = []string{"--user", "is-enabled", manager.name}
		}
	case "openrc":
		name, args = "rc-update", []string{"show", "default"}
	case "launchd":
		domain := "system"
		if manager.user {
			domain = fmt.Sprintf("gui/%d", serviceUID())
		}
		name, args = "launchctl", []string{"print-disabled", domain}
	case "windows":
		name, args = "sc.exe", []string{"qc", manager.name}
	case "runit":
		info, err := os.Lstat(manager.unit)
		return err == nil && info.Mode()&os.ModeSymlink != 0
	case "s6":
		info, err := os.Lstat(filepath.Join(manager.scanDir, manager.name))
		return err == nil && info.Mode()&os.ModeSymlink != 0
	case "sysv":
		matches, _ := filepath.Glob("/etc/rc*.d/[SK]*usenexus")
		return len(matches) > 0
	case "rc.d":
		out, err := exec.Command("sysrc", "-n", "usenexus_enable").CombinedOutput()
		return err == nil && strings.EqualFold(strings.TrimSpace(string(out)), "YES")
	default:
		return false
	}
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return false
	}
	text := strings.ToLower(string(output))
	switch manager.init {
	case "systemd":
		return strings.Contains(text, "enabled")
	case "openrc":
		return strings.Contains(text, "usenexus")
	case "launchd":
		return strings.Contains(text, "io.github.webappsgo.usenexus") && (strings.Contains(text, "=> enabled") || strings.Contains(text, "=> false"))
	case "windows":
		return strings.Contains(text, "auto_start")
	}
	return false
}

func servicePID(manager serviceManager) string {
	var name string
	var args []string
	switch manager.init {
	case "systemd":
		name, args = "systemctl", []string{"show", "--property=MainPID", "--value", manager.name}
		if manager.user {
			args = []string{"--user", "show", "--property=MainPID", "--value", manager.name}
		}
	case "windows":
		name, args = "sc.exe", []string{"queryex", manager.name}
	case "launchd":
		name, args = "launchctl", []string{"list", "io.github.webappsgo.usenexus"}
	case "runit":
		name, args = "sv", []string{"status", manager.unit}
	case "s6":
		name, args = "s6-svstat", []string{filepath.Join(manager.scanDir, manager.name)}
	default:
		if manager.pidFile != "" {
			content, err := os.ReadFile(manager.pidFile)
			if err != nil {
				return ""
			}
			pid := strings.TrimSpace(string(content))
			if _, err := strconv.Atoi(pid); err == nil {
				return pid
			}
		}
		return ""
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if manager.init == "systemd" && len(fields) > 0 && fields[0] != "0" {
		if _, err := strconv.Atoi(fields[0]); err == nil {
			return fields[0]
		}
	}
	for index, field := range fields {
		if strings.Contains(field, "MainPID=") {
			value := strings.TrimPrefix(field, "MainPID=")
			if value != "0" {
				return value
			}
		}
		if strings.EqualFold(strings.TrimSuffix(field, ":"), "PID") {
			valueIndex := index + 1
			if fields[index] == "PID" && valueIndex < len(fields) && fields[valueIndex] == ":" {
				valueIndex++
			}
			if valueIndex < len(fields) {
				return strings.Trim(fields[valueIndex], ")")
			}
		}
		if strings.EqualFold(strings.Trim(field, "(:"), "pid") && index+1 < len(fields) {
			return strings.Trim(fields[index+1], ")")
		}
	}
	if manager.init == "launchd" && len(fields) > 0 && fields[0] != "-" {
		return fields[0]
	}
	return ""
}

func serviceCommandOutput(name string, args ...string) string {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(output))
		if text == "" {
			return "inactive"
		}
		return text
	}
	text := strings.TrimSpace(string(output))
	if text == "" {
		return "active"
	}
	return text
}

func confirmServiceUninstall(input *os.File, output *os.File) error {
	if _, err := fmt.Fprintln(output, "This will delete ALL data, configs, and the system user. Continue? [y/N]"); err != nil {
		return fmt.Errorf("write uninstall confirmation prompt: %w", err)
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && len(answer) == 0 {
		return errors.New("service uninstall cancelled")
	}
	if strings.ToLower(strings.TrimSpace(answer)) != "y" {
		return errors.New("service uninstall cancelled")
	}
	return nil
}

func uniquePaths(values ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		clean := filepath.Clean(value)
		if value == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}
