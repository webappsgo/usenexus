//go:build linux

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
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/usenexus/src/config"
)

const (
	serviceAccountName = "usenexus"
	serviceOrgName     = "webappsgo"
	serviceUserMarker  = ".service-user-created"
)

var reservedServiceIDs = map[int]struct{}{
	101: {}, 102: {}, 103: {}, 104: {}, 105: {}, 106: {}, 107: {}, 108: {}, 109: {}, 110: {},
	170: {}, 171: {}, 172: {}, 173: {}, 174: {}, 175: {}, 176: {}, 177: {}, 178: {}, 179: {},
	980: {}, 981: {}, 982: {}, 983: {}, 984: {}, 985: {}, 986: {}, 987: {}, 988: {}, 989: {},
	990: {}, 991: {}, 992: {}, 993: {}, 994: {}, 995: {}, 996: {}, 997: {}, 998: {}, 999: {}, 65534: {},
}

func isElevated() bool {
	return os.Geteuid() == 0
}

func isSystemMode() bool {
	if isElevated() {
		return true
	}
	account, err := user.Current()
	return err == nil && strings.EqualFold(account.Username, serviceAccountName)
}

func firstPrivilegedPort(cfg config.Config) int {
	if cfg.Server.Port > 0 && cfg.Server.Port < 1024 {
		return cfg.Server.Port
	}
	if cfg.Server.SSL.Enabled && cfg.Server.HTTPSPort > 0 && cfg.Server.HTTPSPort < 1024 {
		return cfg.Server.HTTPSPort
	}
	if cfg.NNTP.Port > 0 && cfg.NNTP.Port < 1024 {
		return cfg.NNTP.Port
	}
	if cfg.Server.SSL.Enabled && cfg.NNTP.TLSPort > 0 && cfg.NNTP.TLSPort < 1024 {
		return cfg.NNTP.TLSPort
	}
	if cfg.SMTPIn.Enabled && cfg.SMTPIn.Port > 0 && cfg.SMTPIn.Port < 1024 {
		return cfg.SMTPIn.Port
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPSubmission.Enabled && cfg.SMTPSubmission.Port > 0 && cfg.SMTPSubmission.Port < 1024 {
		return cfg.SMTPSubmission.Port
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPS.Enabled && cfg.SMTPS.Port > 0 && cfg.SMTPS.Port < 1024 {
		return cfg.SMTPS.Port
	}
	return 0
}

func listenPrivileged(address string, port int) (net.Listener, error) {
	if port <= 0 || port >= 1024 {
		return nil, nil
	}
	parsed, err := netip.ParseAddr(strings.Trim(address, "[]"))
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", address, err)
	}
	return net.Listen("tcp", net.JoinHostPort(parsed.String(), strconv.Itoa(port)))
}

type serviceIdentity struct {
	Name string
	UID  int
	GID  int
}

func ensureServiceAccount(options Options) (serviceIdentity, bool, error) {
	if !isElevated() {
		return serviceIdentity{}, false, errors.New("creating the service account requires root privileges")
	}
	if options.DataDir == "" || safeDirectory(options.DataDir) != nil {
		return serviceIdentity{}, false, fmt.Errorf("service data directory is required and must be safe")
	}
	if err := os.MkdirAll(options.DataDir, 0755); err != nil {
		return serviceIdentity{}, false, fmt.Errorf("create service account home directory: %w", err)
	}
	group, groupErr := user.LookupGroup(serviceAccountName)
	account, userErr := user.Lookup(serviceAccountName)
	if userErr == nil {
		uid, err := strconv.Atoi(account.Uid)
		if err != nil {
			return serviceIdentity{}, false, fmt.Errorf("invalid service UID for %s: %w", serviceAccountName, err)
		}
		gid, err := strconv.Atoi(account.Gid)
		if err != nil {
			return serviceIdentity{}, false, fmt.Errorf("invalid service GID for %s: %w", serviceAccountName, err)
		}
		if groupErr != nil {
			return serviceIdentity{}, false, fmt.Errorf("service user %s exists without its primary group: %w", serviceAccountName, groupErr)
		}
		if group.Gid != account.Gid {
			return serviceIdentity{}, false, fmt.Errorf("service user %s does not use the matching %s group", serviceAccountName, serviceAccountName)
		}
		if uid != gid || uid < 200 || uid > 899 || gid < 200 || gid > 899 {
			return serviceIdentity{}, false, fmt.Errorf("existing service identity must use matching IDs in the range 200-899")
		}
		if _, reserved := reservedServiceIDs[uid]; reserved {
			return serviceIdentity{}, false, fmt.Errorf("existing service identity uses reserved ID %d", uid)
		}
		return serviceIdentity{Name: serviceAccountName, UID: uid, GID: gid}, false, nil
	}
	if !errors.Is(userErr, user.UnknownUserError(serviceAccountName)) && userErr != nil {
		return serviceIdentity{}, false, fmt.Errorf("look up service account %s: %w", serviceAccountName, userErr)
	}
	if groupErr != nil && !errors.Is(groupErr, user.UnknownGroupError(serviceAccountName)) {
		return serviceIdentity{}, false, fmt.Errorf("look up service group %s: %w", serviceAccountName, groupErr)
	}
	uid := 0
	if groupErr == nil {
		groupID, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil || groupID < 200 || groupID > 899 {
			return serviceIdentity{}, false, fmt.Errorf("existing service group %s does not use an available ID in 200-899", serviceAccountName)
		}
		if _, reserved := reservedServiceIDs[groupID]; reserved {
			return serviceIdentity{}, false, fmt.Errorf("existing service group %s uses reserved ID %d", serviceAccountName, groupID)
		}
		if _, lookupErr := user.LookupId(strconv.Itoa(groupID)); lookupErr == nil {
			return serviceIdentity{}, false, fmt.Errorf("existing service group ID %d is already used by another account", groupID)
		}
		uid = groupID
	} else {
		var idErr error
		uid, idErr = findAvailableServiceID()
		if idErr != nil {
			return serviceIdentity{}, false, idErr
		}
	}
	if group == nil {
		if err := createServiceGroup(uid); err != nil {
			return serviceIdentity{}, false, err
		}
		if _, err := user.LookupGroup(serviceAccountName); err != nil {
			return serviceIdentity{}, false, fmt.Errorf("verify service group creation: %w", err)
		}
	}
	if err := createServiceUser(uid, options.DataDir); err != nil {
		return serviceIdentity{}, false, err
	}
	account, err := user.Lookup(serviceAccountName)
	if err != nil {
		return serviceIdentity{}, false, fmt.Errorf("verify service account creation: %w", err)
	}
	actualUID, uidErr := strconv.Atoi(account.Uid)
	actualGID, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || actualUID != uid {
		return serviceIdentity{}, false, errors.New("created service account has unexpected UID/GID")
	}
	actualGroup, err := user.LookupGroup(serviceAccountName)
	if err != nil || actualGroup.Gid != account.Gid {
		return serviceIdentity{}, false, errors.New("created service account does not use its matching primary group")
	}
	if err := writeServiceUserMarker(options.ConfigDir); err != nil {
		return serviceIdentity{}, false, err
	}
	return serviceIdentity{Name: serviceAccountName, UID: actualUID, GID: actualGID}, true, nil
}

func findAvailableServiceID() (int, error) {
	for id := 899; id >= 200; id-- {
		if _, reserved := reservedServiceIDs[id]; reserved {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		}
		return id, nil
	}
	return 0, errors.New("no available service UID/GID in the safe range 200-899")
}

func createServiceGroup(id int) error {
	if groupAdd, err := exec.LookPath("groupadd"); err == nil {
		if commandErr := exec.Command(groupAdd, "--system", "--gid", strconv.Itoa(id), serviceAccountName).Run(); commandErr != nil {
			return fmt.Errorf("create service group %s: %w", serviceAccountName, commandErr)
		}
		return nil
	}
	if addGroup, err := exec.LookPath("addgroup"); err == nil {
		if commandErr := exec.Command(addGroup, "-S", "-g", strconv.Itoa(id), serviceAccountName).Run(); commandErr != nil {
			return fmt.Errorf("create service group %s: %w", serviceAccountName, commandErr)
		}
		return nil
	}
	return errors.New("service account setup requires groupadd or BusyBox addgroup (exit 69)")
}

func createServiceUser(id int, home string) error {
	shell := "/sbin/nologin"
	if _, err := os.Stat(shell); err != nil {
		shell = "/usr/sbin/nologin"
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/false"
		}
	}
	if userAdd, err := exec.LookPath("useradd"); err == nil {
		args := []string{"--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", home, "--no-create-home", "--shell", shell, "--comment", serviceAccountName + " service account", serviceAccountName}
		if commandErr := exec.Command(userAdd, args...).Run(); commandErr != nil {
			return fmt.Errorf("create service user %s: %w", serviceAccountName, commandErr)
		}
		return nil
	}
	if addUser, err := exec.LookPath("adduser"); err == nil {
		args := []string{"-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", serviceAccountName, "-h", home, "-s", shell, "-g", serviceAccountName + " service account", serviceAccountName}
		if commandErr := exec.Command(addUser, args...).Run(); commandErr != nil {
			return fmt.Errorf("create service user %s: %w", serviceAccountName, commandErr)
		}
		return nil
	}
	return errors.New("service account setup requires useradd or BusyBox adduser (exit 69)")
}

func prepareServiceDirectories(options Options, identity serviceIdentity, audit config.AuditLogConfig) error {
	general := []string{options.ConfigDir, options.DataDir, options.DatabasePath, options.SpoolDir, options.CacheDir, options.LogDir}
	for _, directory := range general {
		if directory == "" {
			continue
		}
		if err := safeDirectory(directory); err != nil {
			return err
		}
	}
	private := []string{
		filepath.Join(options.ConfigDir, "ssl"), filepath.Join(options.ConfigDir, "tor"),
		filepath.Join(options.ConfigDir, "i2p"), filepath.Join(options.ConfigDir, "server.d"),
		filepath.Join(options.ConfigDir, "assets"), filepath.Join(options.DataDir, "security"),
		filepath.Join(options.DataDir, "tor"), filepath.Join(options.DataDir, "tor", "site"),
		filepath.Join(options.DataDir, "i2p"), filepath.Join(options.DataDir, "i2p", "site"),
	}
	for _, directory := range general {
		if directory == "" {
			continue
		}
		parent := filepath.Dir(directory)
		if err := ensureSystemDirectory(parent, 0755); err != nil {
			return fmt.Errorf("prepare parent directory %s: %w", parent, err)
		}
	}
	for _, directory := range append(general, private...) {
		if directory == "" {
			continue
		}
		mode := os.FileMode(0755)
		for _, privateDirectory := range private {
			if directory == privateDirectory {
				mode = 0700
				break
			}
		}
		if err := ensureSystemDirectory(directory, mode); err != nil {
			return fmt.Errorf("prepare service directory %s: %w", directory, err)
		}
	}
	runDir := filepath.Join("/var/run", serviceOrgName, serviceAccountName)
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return fmt.Errorf("create service PID directory: %w", err)
	}
	owned := append(general, runDir)
	for _, directory := range owned {
		if directory == "" {
			continue
		}
		if err := chownTreeExcept(directory, options.BackupDir, identity.UID, identity.GID); err != nil {
			return err
		}
	}
	if groupName := strings.TrimSpace(audit.Group); groupName != "" {
		group, err := user.LookupGroup(groupName)
		if err == nil {
			groupID, parseErr := strconv.Atoi(group.Gid)
			if parseErr != nil {
				return fmt.Errorf("parse audit log group ID: %w", parseErr)
			}
			if err := os.Chown(options.LogDir, identity.UID, groupID); err != nil {
				return fmt.Errorf("set audit log directory group: %w", err)
			}
			if err := os.Chmod(options.LogDir, 02750); err != nil {
				return fmt.Errorf("set audit log directory mode: %w", err)
			}
			auditPath := filepath.Join(options.LogDir, audit.Filename)
			if info, statErr := os.Lstat(auditPath); statErr == nil {
				if !info.Mode().IsRegular() {
					return errors.New("audit log path is not a regular file")
				}
				if err := os.Chown(auditPath, identity.UID, groupID); err != nil {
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
		if err := safeDirectory(options.BackupDir); err != nil {
			return err
		}
		if err := os.MkdirAll(options.BackupDir, 0755); err != nil {
			return fmt.Errorf("create backup directory: %w", err)
		}
		if err := os.Chown(options.BackupDir, identity.UID, identity.GID); err != nil {
			return fmt.Errorf("set backup directory ownership: %w", err)
		}
	}
	for _, file := range []string{filepath.Join(options.ConfigDir, "server.yml"), filepath.Join(options.ConfigDir, "secrets.yml")} {
		if _, err := os.Lstat(file); err == nil {
			if err := os.Chmod(file, 0600); err != nil {
				return fmt.Errorf("secure service configuration %s: %w", file, err)
			}
			if err := os.Chown(file, identity.UID, identity.GID); err != nil {
				return fmt.Errorf("set service configuration ownership %s: %w", file, err)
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
				return fmt.Errorf("secure configuration drop-in %s: %w", file, err)
			}
			if err := os.Chown(file, identity.UID, identity.GID); err != nil {
				return fmt.Errorf("set configuration drop-in ownership %s: %w", file, err)
			}
		}
	}
	return nil
}

func ensureSystemDirectory(directory string, mode os.FileMode) error {
	if filepath.Clean(directory) == string(filepath.Separator) {
		return nil
	}
	if err := os.MkdirAll(directory, mode); err != nil {
		return err
	}
	return os.Chmod(directory, mode)
}

func safeDirectory(directory string) error {
	cleaned := filepath.Clean(directory)
	if !filepath.IsAbs(cleaned) || cleaned == string(filepath.Separator) || cleaned == "." {
		return fmt.Errorf("refusing unsafe service directory %q", directory)
	}
	return nil
}

func chownTreeExcept(root, excluded string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if excluded != "" {
			relative, err := filepath.Rel(filepath.Clean(excluded), filepath.Clean(path))
			if err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return os.Lchown(path, uid, gid)
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("set service directory ownership %s: %w", path, err)
		}
		return nil
	})
}

func dropToServiceAccount(identity serviceIdentity, home string, supplementary ...int) error {
	groups := []int{identity.GID}
	for _, groupID := range supplementary {
		if groupID == identity.GID {
			continue
		}
		groups = append(groups, groupID)
	}
	if err := syscall.Setgroups(groups); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(identity.GID); err != nil {
		return fmt.Errorf("drop to service group %s: %w", identity.Name, err)
	}
	if err := syscall.Setuid(identity.UID); err != nil {
		return fmt.Errorf("drop to service user %s: %w", identity.Name, err)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("service privilege drop did not take effect")
	}
	if home != "" {
		if err := os.Setenv("HOME", home); err != nil {
			return fmt.Errorf("set service account home: %w", err)
		}
	}
	return nil
}

func writeServiceUserMarker(configDir string) error {
	markerDir := filepath.Dir(configDir)
	if err := os.MkdirAll(markerDir, 0755); err != nil {
		return fmt.Errorf("create service marker directory: %w", err)
	}
	marker := serviceUserMarkerPath(configDir)
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("record service account ownership: %w", err)
	}
	if _, err := file.WriteString(serviceAccountName + "\n"); err != nil {
		return errors.Join(fmt.Errorf("write service account marker: %w", err), file.Close())
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close service account marker: %w", err)
	}
	return nil
}

func PrepareServiceInstall(options Options) (bool, error) {
	identity, created, err := ensureServiceAccount(options)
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
	if err := prepareServiceDirectories(options, identity, auditConfig); err != nil {
		return false, err
	}
	return created, nil
}

func RemoveServiceAccount(configDir string) error {
	if !isElevated() {
		return errors.New("removing the service account requires root privileges")
	}
	marker := serviceUserMarkerPath(configDir)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("read service account marker: %w", err)
	}
	if err := deleteAccountCommand("userdel", "deluser", serviceAccountName); err != nil {
		return err
	}
	if err := deleteAccountCommand("groupdel", "delgroup", serviceAccountName); err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove service account marker: %w", err)
	}
	return nil
}

func serviceUserMarkerPath(configDir string) string {
	return filepath.Join(filepath.Dir(configDir), serviceUserMarker)
}

func deleteAccountCommand(primary, fallback, name string) error {
	switch primary {
	case "userdel":
		if _, err := user.Lookup(name); errors.Is(err, user.UnknownUserError(name)) {
			return nil
		} else if err != nil {
			return fmt.Errorf("look up service account before removal: %w", err)
		}
	case "groupdel":
		if _, err := user.LookupGroup(name); errors.Is(err, user.UnknownGroupError(name)) {
			return nil
		} else if err != nil {
			return fmt.Errorf("look up service group before removal: %w", err)
		}
	}
	commandPath, err := exec.LookPath(primary)
	if err != nil {
		commandPath, err = exec.LookPath(fallback)
	}
	if err != nil {
		return fmt.Errorf("remove service identity requires %s or %s", primary, fallback)
	}
	if err := exec.Command(commandPath, name).Run(); err != nil {
		return fmt.Errorf("remove service identity %s: %w", name, err)
	}
	return nil
}

func prepareRuntimePrivileges(cfg config.Config, options Options, logger *slog.Logger) (Options, error) {
	if !isElevated() {
		if port := firstPrivilegedPort(cfg); port != 0 {
			return options, fmt.Errorf("port %d requires elevated privileges; install the service or choose a port of 1024 or higher", port)
		}
		return options, nil
	}
	identity, _, err := ensureServiceAccount(options)
	if err != nil {
		return options, err
	}
	if err := prepareServiceDirectories(options, identity, cfg.Server.Logs.Audit); err != nil {
		return options, err
	}
	var bindErr error
	if options.HTTPListener == nil {
		options.HTTPListener, bindErr = listenPrivileged(cfg.Server.Address, cfg.Server.Port)
		if bindErr != nil {
			return options, fmt.Errorf("bind HTTP listener before privilege drop: %w", bindErr)
		}
	}
	if cfg.Server.SSL.Enabled && options.HTTPSListener == nil {
		options.HTTPSListener, bindErr = listenPrivileged(cfg.Server.Address, cfg.Server.HTTPSPort)
		if bindErr != nil {
			return options, fmt.Errorf("bind HTTPS listener before privilege drop: %w", bindErr)
		}
	}
	if options.NNTPListener == nil {
		options.NNTPListener, bindErr = listenPrivileged(cfg.NNTP.Address, cfg.NNTP.Port)
		if bindErr != nil {
			return options, fmt.Errorf("bind NNTP listener before privilege drop: %w", bindErr)
		}
	}
	if cfg.Server.SSL.Enabled && options.NNTPSListener == nil {
		options.NNTPSListener, bindErr = listenPrivileged(cfg.NNTP.Address, cfg.NNTP.TLSPort)
		if bindErr != nil {
			return options, fmt.Errorf("bind NNTPS listener before privilege drop: %w", bindErr)
		}
	}
	if cfg.SMTPIn.Enabled && options.SMTPListener == nil {
		options.SMTPListener, bindErr = listenPrivileged(cfg.SMTPIn.Address, cfg.SMTPIn.Port)
		if bindErr != nil {
			return options, fmt.Errorf("bind inbound SMTP listener before privilege drop: %w", bindErr)
		}
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPSubmission.Enabled && options.SMTPSubmissionListener == nil {
		options.SMTPSubmissionListener, bindErr = listenPrivileged(cfg.SMTPSubmission.Address, cfg.SMTPSubmission.Port)
		if bindErr != nil {
			return options, fmt.Errorf("bind SMTP submission listener before privilege drop: %w", bindErr)
		}
	}
	if cfg.Server.SSL.Enabled && cfg.SMTPS.Enabled && options.SMTPSListener == nil {
		options.SMTPSListener, bindErr = listenPrivileged(cfg.SMTPS.Address, cfg.SMTPS.Port)
		if bindErr != nil {
			return options, fmt.Errorf("bind SMTPS listener before privilege drop: %w", bindErr)
		}
	}
	var auditGroupIDs []int
	if groupName := strings.TrimSpace(cfg.Server.Logs.Audit.Group); groupName != "" {
		if group, lookupErr := user.LookupGroup(groupName); lookupErr == nil {
			if groupID, parseErr := strconv.Atoi(group.Gid); parseErr == nil {
				auditGroupIDs = append(auditGroupIDs, groupID)
			}
		}
	}
	if err := dropToServiceAccount(identity, options.DataDir, auditGroupIDs...); err != nil {
		return options, err
	}
	logger.Info("dropped privileges to service account", "user", identity.Name)
	return options, nil
}
