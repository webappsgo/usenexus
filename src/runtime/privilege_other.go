//go:build !linux && !windows

package runtime

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
	"golang.org/x/sys/unix"
)

const nonLinuxServiceMarker = ".service-user-created"

func isElevated() bool {
	return os.Geteuid() == 0
}

func isSystemMode() bool {
	if isElevated() {
		return true
	}
	account, err := user.Current()
	return err == nil && strings.EqualFold(account.Username, "usenexus")
}

var platformReservedServiceIDs = map[int]bool{101: true, 102: true, 103: true, 104: true, 105: true, 106: true, 107: true, 108: true, 109: true, 110: true, 170: true, 171: true, 172: true, 173: true, 174: true, 175: true, 176: true, 177: true, 178: true, 179: true, 980: true, 981: true, 982: true, 983: true, 984: true, 985: true, 986: true, 987: true, 988: true, 989: true, 990: true, 991: true, 992: true, 993: true, 994: true, 995: true, 996: true, 997: true, 998: true, 999: true, 65534: true}

func prepareRuntimePrivileges(cfg config.Config, options Options, logger *slog.Logger) (Options, error) {
	if os.Geteuid() != 0 {
		if port := nonLinuxPrivilegedPort(cfg); port != 0 {
			return options, fmt.Errorf("port %d requires elevated privileges; install the service or choose a port of 1024 or higher", port)
		}
		return options, nil
	}
	identity, created, err := ensurePlatformServiceAccount(options)
	if err != nil {
		return options, err
	}
	if err := preparePlatformDirectories(options, identity, cfg.Server.Logs.Audit); err != nil {
		return options, err
	}
	if created {
		if err := writePlatformServiceMarker(options.ConfigDir); err != nil {
			return options, err
		}
	}
	for field, listener := range map[*net.Listener]struct {
		address string
		port    int
	}{
		&options.HTTPListener:           {cfg.Server.Address, cfg.Server.Port},
		&options.HTTPSListener:          {cfg.Server.Address, cfg.Server.HTTPSPort},
		&options.NNTPListener:           {cfg.NNTP.Address, cfg.NNTP.Port},
		&options.NNTPSListener:          {cfg.NNTP.Address, cfg.NNTP.TLSPort},
		&options.SMTPListener:           {cfg.SMTPIn.Address, cfg.SMTPIn.Port},
		&options.SMTPSubmissionListener: {cfg.SMTPSubmission.Address, cfg.SMTPSubmission.Port},
		&options.SMTPSListener:          {cfg.SMTPS.Address, cfg.SMTPS.Port},
	} {
		if listener.port <= 0 || listener.port >= 1024 || *field != nil {
			continue
		}
		if field == &options.HTTPSListener && !cfg.Server.SSL.Enabled || field == &options.NNTPSListener && !cfg.Server.SSL.Enabled || field == &options.SMTPListener && !cfg.SMTPIn.Enabled || field == &options.SMTPSubmissionListener && (!cfg.SMTPSubmission.Enabled || !cfg.Server.SSL.Enabled) || field == &options.SMTPSListener && (!cfg.SMTPS.Enabled || !cfg.Server.SSL.Enabled) {
			continue
		}
		ip, parseErr := netip.ParseAddr(strings.Trim(listener.address, "[]"))
		if parseErr != nil {
			return options, parseErr
		}
		bound, listenErr := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(listener.port)))
		if listenErr != nil {
			return options, listenErr
		}
		*field = bound
	}
	if err := setServiceGroups(identity.gid); err != nil {
		return options, err
	}
	if err := unix.Setgid(identity.gid); err != nil {
		return options, err
	}
	if err := unix.Setuid(identity.uid); err != nil {
		return options, err
	}
	if os.Geteuid() == 0 {
		return options, errors.New("service privilege drop did not take effect")
	}
	if options.DataDir != "" {
		_ = os.Setenv("HOME", options.DataDir)
	}
	logger.Info("dropped privileges to service account", "user", "usenexus")
	return options, nil
}

type platformServiceIdentity struct{ uid, gid int }

func ensurePlatformServiceAccount(options Options) (platformServiceIdentity, bool, error) {
	if os.Geteuid() != 0 {
		return platformServiceIdentity{}, false, errors.New("service account setup requires root privileges")
	}
	if options.DataDir == "" || !filepath.IsAbs(options.DataDir) || filepath.Clean(options.DataDir) == string(filepath.Separator) {
		return platformServiceIdentity{}, false, errors.New("service data directory is required and must be safe")
	}
	if err := os.MkdirAll(options.DataDir, 0755); err != nil {
		return platformServiceIdentity{}, false, fmt.Errorf("create service account home directory: %w", err)
	}
	account, accountErr := user.Lookup("usenexus")
	if accountErr == nil {
		uid, uidErr := strconv.Atoi(account.Uid)
		gid, gidErr := strconv.Atoi(account.Gid)
		group, groupErr := user.LookupGroup("usenexus")
		maxID := 899
		if runtime.GOOS == "darwin" {
			maxID = 399
		}
		if uidErr != nil || gidErr != nil || groupErr != nil || uid != gid || group.Gid != account.Gid || uid < 200 || uid > maxID || platformReservedServiceIDs[uid] {
			return platformServiceIdentity{}, false, errors.New("existing usenexus account must use its matching unreserved UID/GID in the safe range")
		}
		return platformServiceIdentity{uid, gid}, false, nil
	}
	if !errors.Is(accountErr, user.UnknownUserError("usenexus")) {
		return platformServiceIdentity{}, false, fmt.Errorf("look up service account: %w", accountErr)
	}
	min, max := 200, 899
	if runtime.GOOS == "darwin" {
		max = 399
	}
	id := 0
	group, groupErr := user.LookupGroup("usenexus")
	if groupErr == nil {
		groupID, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil || groupID < min || groupID > max || platformReservedServiceIDs[groupID] {
			return platformServiceIdentity{}, false, errors.New("existing service group has an unsafe numeric ID")
		}
		if _, err := user.LookupId(strconv.Itoa(groupID)); err == nil {
			return platformServiceIdentity{}, false, errors.New("existing service group ID is assigned to another user")
		}
		id = groupID
	} else if !errors.Is(groupErr, user.UnknownGroupError("usenexus")) {
		return platformServiceIdentity{}, false, fmt.Errorf("look up service group: %w", groupErr)
	}
	if id == 0 {
		for candidate := max; candidate >= min; candidate-- {
			if platformReservedServiceIDs[candidate] {
				continue
			}
			if _, err := user.LookupId(strconv.Itoa(candidate)); err == nil {
				continue
			}
			if _, err := user.LookupGroupId(strconv.Itoa(candidate)); err == nil {
				continue
			}
			id = candidate
			break
		}
	}
	if id == 0 {
		return platformServiceIdentity{}, false, fmt.Errorf("no available service UID/GID in safe range %d-%d", min, max)
	}
	if runtime.GOOS == "darwin" {
		commands := [][]string{}
		if groupErr != nil {
			commands = append(commands, []string{"dscl", ".", "-create", "/Groups/usenexus", "PrimaryGroupID", strconv.Itoa(id)}, []string{"dscl", ".", "-create", "/Groups/usenexus", "Password", "*"})
		}
		commands = append(commands, []string{"dscl", ".", "-create", "/Users/usenexus", "UniqueID", strconv.Itoa(id)}, []string{"dscl", ".", "-create", "/Users/usenexus", "PrimaryGroupID", strconv.Itoa(id)}, []string{"dscl", ".", "-create", "/Users/usenexus", "UserShell", "/usr/bin/false"}, []string{"dscl", ".", "-create", "/Users/usenexus", "RealName", "usenexus service account"}, []string{"dscl", ".", "-create", "/Users/usenexus", "NFSHomeDirectory", options.DataDir}, []string{"dscl", ".", "-create", "/Users/usenexus", "Password", "*"}, []string{"dscl", ".", "-create", "/Users/usenexus", "IsHidden", "1"})
		for _, command := range commands {
			if err := exec.Command(command[0], command[1:]...).Run(); err != nil {
				return platformServiceIdentity{}, false, fmt.Errorf("create macOS service identity: %w", err)
			}
		}
	} else {
		if groupErr != nil {
			if err := exec.Command("pw", "groupadd", "-n", "usenexus", "-g", strconv.Itoa(id)).Run(); err != nil {
				return platformServiceIdentity{}, false, err
			}
		}
		if err := exec.Command("pw", "useradd", "-n", "usenexus", "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", options.DataDir, "-s", "/usr/sbin/nologin", "-c", "usenexus service account").Run(); err != nil {
			return platformServiceIdentity{}, false, err
		}
	}
	return platformServiceIdentity{id, id}, true, nil
}

func preparePlatformDirectories(options Options, identity platformServiceIdentity, audit config.AuditLogConfig) error {
	privateDirs := []string{filepath.Join(options.ConfigDir, "ssl"), filepath.Join(options.ConfigDir, "server.d"), filepath.Join(options.DataDir, "security")}
	ownedDirs := []string{options.ConfigDir, options.DataDir, options.DatabasePath, options.SpoolDir, options.CacheDir, options.LogDir}
	for _, dir := range append(append([]string{}, ownedDirs...), privateDirs...) {
		if dir == "" {
			continue
		}
		if !filepath.IsAbs(dir) || filepath.Clean(dir) == string(filepath.Separator) {
			return fmt.Errorf("refusing unsafe service directory %q", dir)
		}
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if strings.HasSuffix(dir, string(filepath.Separator)+"ssl") || strings.HasSuffix(dir, string(filepath.Separator)+"server.d") || strings.HasSuffix(dir, string(filepath.Separator)+"security") {
			if err := os.Chmod(dir, 0700); err != nil {
				return err
			}
		}
	}
	for _, dir := range ownedDirs {
		if dir != "" {
			if err := chownPlatformTree(dir, options.BackupDir, identity.uid, identity.gid); err != nil {
				return err
			}
		}
	}
	for _, dir := range privateDirs {
		if err := os.Chmod(dir, 0700); err != nil {
			return err
		}
		if err := os.Chown(dir, identity.uid, identity.gid); err != nil {
			return err
		}
	}
	if options.LogDir != "" {
		if err := os.Chmod(options.LogDir, 0755); err != nil {
			return fmt.Errorf("set audit log directory mode: %w", err)
		}
		auditFilename := audit.Filename
		if auditFilename == "" {
			auditFilename = "audit.log"
		}
		auditPath := filepath.Join(options.LogDir, auditFilename)
		if info, statErr := os.Lstat(auditPath); statErr == nil {
			if !info.Mode().IsRegular() {
				return errors.New("audit log path is not a regular file")
			}
			if err := os.Chown(auditPath, identity.uid, identity.gid); err != nil {
				return fmt.Errorf("set audit log file ownership: %w", err)
			}
			if err := os.Chmod(auditPath, 0600); err != nil {
				return fmt.Errorf("set audit log file mode: %w", err)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect audit log path: %w", statErr)
		}
	}
	if groupName := strings.TrimSpace(audit.Group); groupName != "" && options.LogDir != "" {
		if group, err := user.LookupGroup(groupName); err == nil {
			groupID, parseErr := strconv.Atoi(group.Gid)
			if parseErr != nil {
				return fmt.Errorf("parse audit log group ID: %w", parseErr)
			}
			if err := os.Chown(options.LogDir, identity.uid, groupID); err != nil {
				return fmt.Errorf("set audit log directory group: %w", err)
			}
			if err := os.Chmod(options.LogDir, 02750); err != nil {
				return fmt.Errorf("set audit log directory mode: %w", err)
			}
			auditFilename := audit.Filename
			if auditFilename == "" {
				auditFilename = "audit.log"
			}
			auditPath := filepath.Join(options.LogDir, auditFilename)
			if info, statErr := os.Lstat(auditPath); statErr == nil {
				if !info.Mode().IsRegular() {
					return errors.New("audit log path is not a regular file")
				}
				if err := os.Chown(auditPath, identity.uid, groupID); err != nil {
					return fmt.Errorf("set audit log file group: %w", err)
				}
				if err := os.Chmod(auditPath, 0640); err != nil {
					return fmt.Errorf("set audit log file mode: %w", err)
				}
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return fmt.Errorf("inspect audit log path: %w", statErr)
			}
		}
	}
	if options.BackupDir != "" {
		if err := os.MkdirAll(options.BackupDir, 0755); err != nil {
			return err
		}
		if err := os.Chown(options.BackupDir, identity.uid, identity.gid); err != nil {
			return err
		}
	}
	for _, file := range []string{filepath.Join(options.ConfigDir, "server.yml"), filepath.Join(options.ConfigDir, "secrets.yml")} {
		if _, err := os.Lstat(file); err == nil {
			if err := os.Chmod(file, 0600); err != nil {
				return err
			}
			if err := os.Chown(file, identity.uid, identity.gid); err != nil {
				return err
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(options.ConfigDir, "server.d")); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			file := filepath.Join(options.ConfigDir, "server.d", entry.Name())
			if err := os.Chmod(file, 0600); err != nil {
				return err
			}
			if err := os.Chown(file, identity.uid, identity.gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func chownPlatformTree(root, excluded string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if excluded != "" {
			relative, err := filepath.Rel(filepath.Clean(excluded), filepath.Clean(path))
			if err == nil && (relative == "." || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return os.Lchown(path, uid, gid)
		}
		return os.Chown(path, uid, gid)
	})
}

func writePlatformServiceMarker(configDir string) error {
	path := filepath.Join(filepath.Dir(configDir), nonLinuxServiceMarker)
	return os.WriteFile(path, []byte("usenexus\n"), 0600)
}

func PrepareServiceInstall(options Options) (bool, error) {
	identity, created, err := ensurePlatformServiceAccount(options)
	if err != nil {
		return false, err
	}
	auditConfig := config.DefaultAuditLogConfig()
	if options.ConfigDir != "" {
		configPath := filepath.Join(options.ConfigDir, "server.yml")
		if _, statErr := os.Stat(configPath); statErr == nil {
			loaded, loadErr := config.Load(configPath)
			if loadErr != nil {
				return false, fmt.Errorf("load audit log permissions for service installation: %w", loadErr)
			}
			auditConfig = loaded.Server.Logs.Audit
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("inspect server configuration for service installation: %w", statErr)
		}
	}
	if err := preparePlatformDirectories(options, identity, auditConfig); err != nil {
		return false, err
	}
	if created {
		if err := writePlatformServiceMarker(options.ConfigDir); err != nil {
			return false, err
		}
	}
	return created, nil
}

func RemoveServiceAccount(configDir string) error {
	if os.Geteuid() != 0 {
		return errors.New("removing the service account requires root privileges")
	}
	marker := filepath.Join(filepath.Dir(configDir), nonLinuxServiceMarker)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		if _, err := user.Lookup("usenexus"); err == nil {
			if err := exec.Command("dscl", ".", "-delete", "/Users/usenexus").Run(); err != nil {
				return err
			}
		}
		if _, err := user.LookupGroup("usenexus"); err == nil {
			if err := exec.Command("dscl", ".", "-delete", "/Groups/usenexus").Run(); err != nil {
				return err
			}
		}
	} else {
		if _, err := user.Lookup("usenexus"); err == nil {
			if err := exec.Command("pw", "userdel", "-n", "usenexus").Run(); err != nil {
				return err
			}
		}
		if _, err := user.LookupGroup("usenexus"); err == nil {
			if err := exec.Command("pw", "groupdel", "-n", "usenexus").Run(); err != nil {
				return err
			}
		}
	}
	return os.Remove(marker)
}

func nonLinuxPrivilegedPort(cfg config.Config) int {
	ports := []int{cfg.Server.Port}
	if cfg.Server.SSL.Enabled {
		ports = append(ports, cfg.Server.HTTPSPort)
	}
	ports = append(ports, cfg.NNTP.Port)
	if cfg.Server.SSL.Enabled {
		ports = append(ports, cfg.NNTP.TLSPort)
	}
	if cfg.SMTPIn.Enabled {
		ports = append(ports, cfg.SMTPIn.Port)
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPSubmission.Enabled {
		ports = append(ports, cfg.SMTPSubmission.Port)
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPS.Enabled {
		ports = append(ports, cfg.SMTPS.Port)
	}
	for _, port := range ports {
		if port > 0 && port < 1024 {
			return port
		}
	}
	return 0
}
