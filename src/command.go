package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	appmode "github.com/webappsgo/usenexus/src/mode"
	"github.com/webappsgo/usenexus/src/paths"
	serverruntime "github.com/webappsgo/usenexus/src/runtime"
	"github.com/webappsgo/usenexus/src/server/store"
	"github.com/webappsgo/usenexus/src/svcmgr"
	"github.com/webappsgo/usenexus/src/updater"
	"golang.org/x/term"
)

var updateClient = updater.NewClient()
var maintenanceHelpLanguage = "en"

func run(args []string) error {
	name := filepath.Base(os.Args[0])
	maintenanceHelpLanguage = requestedMaintenanceLanguage(args)
	originalArgs := args
	args = normalizeUpdateArguments(args)
	serviceRun := false
	parseArgs := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--service-run" {
			serviceRun = true
			continue
		}
		parseArgs = append(parseArgs, arg)
	}
	if command, ok := commandHelp(originalArgs, "shell", "service", "maintenance", "update"); ok {
		if command == "service" {
			return svcmgr.Help()
		}
		printCommandHelp(command, name)
		return nil
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	showHelp := fs.Bool("help", false, "Show help")
	showVersion := fs.Bool("version", false, "Show version")
	showStatus := fs.Bool("status", false, "Show server status and health")
	configDir := fs.String("config", "", "Configuration directory")
	dataDir := fs.String("data", "", "Data directory")
	cacheDir := fs.String("cache", "", "Cache directory")
	logDir := fs.String("log", "", "Log directory")
	backupDir := fs.String("backup", "", "Backup directory")
	pidFile := fs.String("pid", "", "PID file path")
	address := fs.String("address", "", "HTTP listen address")
	port := fs.String("port", "", "Listen port: one port or HTTP,HTTPS")
	mode := fs.String("mode", "", "Application mode: production, development, or debug")
	baseURL := fs.String("baseurl", "/", "URL path prefix")
	daemon := fs.Bool("daemon", false, "Run as a background daemon")
	debug := fs.Bool("debug", false, "Enable debug logging")
	color := fs.String("color", "auto", "Color output: auto, on, or off")
	language := fs.String("lang", "", "Language for command output")
	serviceOp := fs.String("service", "", "Service operation")
	maintenance := fs.String("maintenance", "", "Maintenance operation")
	update := fs.String("update", "", "Update operation")
	shell := fs.String("shell", "", "Shell integration operation")
	fs.Usage = func() { printHelp(name, fs) }
	if err := fs.Parse(parseArgs); err != nil {
		return fmt.Errorf("invalid command arguments; run %s --help", name)
	}
	if *language != "" {
		maintenanceHelpLanguage = i18n.NormalizeLanguage(*language)
	}
	debugFlagSet, baseURLFlagSet := false, false
	fs.Visit(func(item *flag.Flag) {
		switch item.Name {
		case "debug":
			debugFlagSet = true
		case "baseurl":
			baseURLFlagSet = true
		}
	})
	if *showHelp {
		printHelp(name, fs)
		return nil
	}
	if *showVersion {
		fmt.Printf("%s %s (%s)\n", name, Version, CommitID)
		fmt.Printf("Built: %s\n", BuildDate)
		return nil
	}
	if strings.ToLower(strings.TrimSpace(*color)) != "auto" {
		if _, err := config.ParseBool(*color, false); err != nil {
			return fmt.Errorf("invalid --color value %q", *color)
		}
	}
	resolved := paths.Resolve()
	if *configDir != "" {
		resolved.Config = *configDir
	}
	if *dataDir != "" {
		resolved.Data = *dataDir
		resolved.DB = filepath.Join(*dataDir, "db")
		resolved.Spool = filepath.Join(*dataDir, "spool")
	}
	if *cacheDir != "" {
		resolved.Cache = *cacheDir
	}
	if *logDir != "" {
		resolved.Logs = *logDir
	}
	if *backupDir != "" {
		resolved.Backup = *backupDir
	}
	directorySettings := config.PeekDirectorySettings(resolved.Config)
	if *dataDir == "" && os.Getenv("DATA_DIR") == "" && directorySettings.Data != "" {
		resolved.Data = directorySettings.Data
		if os.Getenv("DATABASE_DIR") == "" {
			resolved.DB = filepath.Join(resolved.Data, "db")
		}
		resolved.Spool = filepath.Join(resolved.Data, "spool")
	}
	if *cacheDir == "" && os.Getenv("CACHE_DIR") == "" && directorySettings.Cache != "" {
		resolved.Cache = directorySettings.Cache
	}
	if *logDir == "" && os.Getenv("LOG_DIR") == "" && directorySettings.Log != "" {
		resolved.Logs = directorySettings.Log
	}
	if *backupDir == "" && os.Getenv("BACKUP_DIR") == "" && directorySettings.Backup != "" {
		resolved.Backup = directorySettings.Backup
	}
	validatedPaths, err := paths.Validate(resolved)
	if err != nil {
		return err
	}
	resolved = validatedPaths
	if *serviceOp != "" || *maintenance != "" || *update != "" || *shell != "" {
		return runCommand(name, *serviceOp, *maintenance, *update, *shell, resolved, fs.Args())
	}
	if !*showStatus {
		executable, executableErr := os.Executable()
		if executableErr != nil {
			return fmt.Errorf("resolve executable for pending update: %w", executableErr)
		}
		var consumed bool
		var consumeErr error
		if runtime.GOOS == "windows" {
			consumed, consumeErr = updateClient.ConsumeWindowsAttempt(resolved.Data, executable, Version)
		} else {
			consumed, consumeErr = updateClient.ConsumeUnixUserAttempt(resolved.Data, executable, Version)
		}
		if consumeErr != nil {
			return fmt.Errorf("consume update attempt marker: %w", consumeErr)
		}
		if consumed {
			markerName := updater.UpdateAttemptEnvironmentName(updateClient.ProjectName)
			if err := os.Setenv(markerName, Version); err != nil {
				return fmt.Errorf("set consumed update attempt marker: %w", err)
			}
		}
	}
	var updateRecovery *updater.RecoveryResult
	const updateRecoveryEnvironment = "USENEXUS_UPDATE_RECOVERY"
	if encodedRecovery := os.Getenv(updateRecoveryEnvironment); encodedRecovery != "" {
		if len(encodedRecovery) > 2048 {
			return errors.New("update recovery result is too large")
		}
		if err := os.Unsetenv(updateRecoveryEnvironment); err != nil {
			return fmt.Errorf("clear update recovery result: %w", err)
		}
		var recovery updater.RecoveryResult
		if err := json.Unmarshal([]byte(encodedRecovery), &recovery); err != nil || updater.ValidateRecoveryResult(recovery) != nil || recovery.Action != "rolled_back" {
			return errors.New("update recovery result is invalid")
		}
		updateRecovery = &recovery
	}
	if runtime.GOOS == "windows" && !*showStatus && updateRecovery == nil {
		recovery, recoveryErr := updateClient.ReadWindowsRollbackNotification(resolved.Data, Version)
		if recoveryErr != nil {
			return fmt.Errorf("read Windows update rollback notification: %w", recoveryErr)
		}
		if recovery != nil {
			updateRecovery = recovery
		}
	}
	if !*showStatus && (!serviceRun || runtime.GOOS != "windows" || paths.IsPrivileged()) {
		executable, executableErr := os.Executable()
		if executableErr != nil {
			return fmt.Errorf("resolve executable for pending update recovery: %w", executableErr)
		}
		recovery, recoveryErr := updateClient.RecoverPending(resolved.Data, executable, Version)
		if recoveryErr != nil {
			return fmt.Errorf("recover pending update: %w", recoveryErr)
		}
		if recovery.Action == "rolled_back" {
			if err := updater.ValidateRecoveryResult(recovery); err != nil {
				return fmt.Errorf("validate update rollback result: %w", err)
			}
			markerName := updater.UpdateAttemptEnvironmentName(updateClient.ProjectName)
			if err := os.Unsetenv(markerName); err != nil {
				return fmt.Errorf("clear failed update attempt marker: %w", err)
			}
			encoded, err := json.Marshal(recovery)
			if err != nil {
				return fmt.Errorf("encode update recovery result: %w", err)
			}
			if err := os.Setenv(updateRecoveryEnvironment, string(encoded)); err != nil {
				return fmt.Errorf("pass update recovery result to restored server: %w", err)
			}
			return updateClient.RestartSelfWithArgs(restartArguments(os.Args[1:]))
		}
		if recovery.Action != "" {
			if err := updater.ValidateRecoveryResult(recovery); err != nil {
				return fmt.Errorf("validate update recovery result: %w", err)
			}
			updateRecovery = &recovery
		}
	}
	if paths.IsPrivileged() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		executable, executableErr := os.Executable()
		if executableErr != nil {
			cancel()
			return fmt.Errorf("resolve executable for staged update: %w", executableErr)
		}
		applied, updateErr := updateClient.ApplyStaged(ctx, Version, BuildEpoch, resolved.Data, executable)
		cancel()
		if updateErr != nil {
			fmt.Fprintf(os.Stderr, "%s: staged update could not be applied: %v\n", name, updateErr)
			if applied {
				return updateClient.RestartSelf()
			}
		} else if applied {
			return updateClient.RestartSelf()
		}
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return err
	}
	cfg, err := config.LoadWithOptions(configFile, config.LoadOptions{PortOverridden: *port != ""})
	if err != nil {
		return err
	}
	if baseURLFlagSet {
		cfg.Server.BaseURL = *baseURL
	}
	if *address != "" {
		cfg.Server.Address = *address
	}
	if *port != "" {
		httpPort, httpsPort, dual, portErr := config.ParsePortSpec(*port)
		if portErr != nil {
			return fmt.Errorf("invalid --port: %w", portErr)
		}
		cfg.Server.Port, cfg.Server.PortSpec = httpPort, *port
		if dual {
			cfg.Server.HTTPSPort = httpsPort
		} else {
			cfg.Server.HTTPSPort = 0
		}
	}
	selectedMode, err := appmode.ResolveAppMode(*mode, os.Getenv("MODE"), cfg.Server.Mode)
	if err != nil {
		return err
	}
	cfg.Server.Mode = string(selectedMode)
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.Server.DebugEnabled = appmode.IsDebugFlagEnabled(debugFlagSet, *debug, os.Getenv("DEBUG"), selectedMode)
	if *showStatus {
		return statusCheck(cfg.Server.Address, cfg.Server.Port, cfg, resolved)
	}
	if *daemon {
		return fmt.Errorf("daemon mode is available only through a service manager")
	}
	if *pidFile != "" {
		return fmt.Errorf("explicit PID files are not enabled")
	}
	_ = language
	dataPath := resolved.DB
	if cfg.Database.Driver != "sqlite" && cfg.Database.DSN != "" {
		dataPath = resolved.Data
	}
	var colorOverride *bool
	if strings.ToLower(strings.TrimSpace(*color)) != "auto" {
		colorEnabled, _ := config.ParseBool(*color, false)
		colorOverride = &colorEnabled
	}
	ctx := context.Background()
	serve := func(serviceCtx context.Context) error {
		return serverruntime.Run(serviceCtx, cfg, serverruntime.Options{
			ConfigDir:             resolved.Config,
			DataDir:               resolved.Data,
			DatabasePath:          dataPath,
			SpoolDir:              resolved.Spool,
			CacheDir:              resolved.Cache,
			LogDir:                resolved.Logs,
			BackupDir:             resolved.Backup,
			ManagePrivileges:      true,
			Supervised:            serviceRun || hasServiceSupervisor(),
			Version:               Version,
			CommitID:              CommitID,
			BuildDate:             BuildDate,
			BuildEpoch:            BuildEpoch,
			SetupTokenOutput:      os.Stdout,
			SetupTokenOutputIsTTY: term.IsTerminal(int(os.Stdout.Fd())),
			ColorOverride:         colorOverride,
			UpdateRecovery:        updateRecovery,
		})
	}
	if serviceRun {
		return runInWindowsService(serve)
	}
	return serve(ctx)
}

func requestedMaintenanceLanguage(arguments []string) string {
	for index, argument := range arguments {
		if strings.HasPrefix(argument, "--lang=") {
			return i18n.NormalizeLanguage(strings.TrimPrefix(argument, "--lang="))
		}
		if argument == "--lang" && index+1 < len(arguments) {
			return i18n.NormalizeLanguage(arguments[index+1])
		}
	}
	return "en"
}

func hasServiceSupervisor() bool {
	for _, name := range []string{"INVOCATION_ID", "RC_SVCNAME", "S6_SERVICE_DIR", "SVDIR", "LAUNCH_JOBKEY_LABEL"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return true
		}
	}
	if runtime.GOOS != "linux" {
		return false
	}
	parent, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm"))
	if err != nil {
		return false
	}
	name := strings.TrimSpace(string(parent))
	return name == "runsv" || name == "s6-supervise" || name == "daemon"
}

func statusCheck(address string, port int, cfg config.Config, resolved paths.Paths) (resultErr error) {
	client := &http.Client{Timeout: 3 * time.Second}
	url := "http://" + net.JoinHostPort(strings.Trim(address, "[]"), fmt.Sprint(port)) + "/server/healthz"
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("server is unhealthy: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("server is unhealthy: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close server health response: %w", err))
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("server is unhealthy: HTTP %d", response.StatusCode)
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(response.Body).Decode(&health); err != nil {
		return fmt.Errorf("server health response is invalid: %w", err)
	}
	if health.Status != "healthy" {
		status := health.Status
		if status == "" {
			status = "unhealthy"
		}
		return fmt.Errorf("server is %s", status)
	}
	fmt.Println("Server is healthy")
	stateCtx, cancelState := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelState()
	stateStore, storeErr := openConfiguredStore(stateCtx, cfg, resolved.Config, resolved.DB)
	if storeErr != nil {
		fmt.Println("Update: unknown")
		return nil
	}
	defer func() {
		if err := stateStore.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update state database: %w", err))
		}
	}()
	state, found, stateErr := stateStore.ReadUpdateCheckState(stateCtx)
	if stateErr != nil || !found {
		fmt.Println("Update: unknown")
		return nil
	}
	if state.CheckedAt.After(time.Now().UTC()) || time.Since(state.CheckedAt) > 48*time.Hour || state.CurrentVersion != Version {
		fmt.Printf("Update: unknown (last successful check: %s)\n", state.CheckedAt.Format(time.RFC3339))
		return nil
	}
	updateStatus := "current"
	if state.Available {
		updateStatus = "available"
	}
	tasks, taskErr := stateStore.SchedulerTasks(stateCtx)
	if taskErr != nil {
		fmt.Printf("Update: %s (last successful result; latest task state unavailable)\n", updateStatus)
		return nil
	}
	for _, task := range tasks {
		if task.ID == "update_check" && task.LastStatus == "failed" {
			fmt.Printf("Update: %s (last successful result; latest check failed)\n", updateStatus)
			return nil
		}
	}
	fmt.Printf("Update: %s\n", updateStatus)
	return nil
}

func openConfiguredStore(ctx context.Context, cfg config.Config, configDir, dataDir string) (*store.Store, error) {
	return store.OpenConfigured(ctx, cfg, configDir, dataDir)
}

func commandHelp(args []string, commands ...string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i+1] != "--help" && args[i+1] != "-h" && args[i+1] != "help" {
			continue
		}
		for _, command := range commands {
			if args[i] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

func printHelp(name string, fs *flag.FlagSet) {
	fmt.Printf("%s %s - Usenet and mailing-list bridge\n\nUsage: %s [flags]\n\n", name, Version, name)
	fs.PrintDefaults()
}

func printCommandHelp(command, binaryName string) {
	switch command {
	case "shell":
		fmt.Print(shellHelp(binaryName))
	case "maintenance":
		fmt.Print(maintenanceHelp(binaryName))
	case "update":
		fmt.Print(updateHelp(binaryName))
	}
}

func runCommand(name, service, maintenance, update, shell string, resolved paths.Paths, positional []string) error {
	if service != "" {
		return svcmgr.Run(service)
	}
	if maintenance != "" {
		if maintenance == "--help" {
			printCommandHelp("maintenance", name)
			return nil
		}
		if maintenance == "update" {
			operation := "yes"
			if len(positional) > 0 {
				operation = positional[0]
				positional = positional[1:]
			}
			return runUpdateCommand(name, operation, resolved, positional)
		}
		if maintenance == "backup" {
			if len(positional) > 0 && positional[0] == "test" {
				return runMaintenanceBackupTest(name, resolved, positional[1:], os.Stdout)
			}
			return runMaintenanceBackup(name, resolved, positional)
		}
		if maintenance == "restore" {
			interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
			return runMaintenanceRestore(name, resolved, positional, serverruntime.IsElevated(), interactive)
		}
		if maintenance == "setup-token" {
			return runMaintenanceSetupToken(resolved, positional, os.Stdout, serverruntime.IsElevated(), term.IsTerminal(int(os.Stdout.Fd())))
		}
		if maintenance == "setup" {
			interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
			return runMaintenanceSetup(name, resolved, positional, os.Stdin, os.Stdout, serverruntime.IsElevated(), interactive)
		}
		if maintenance == "data" {
			if len(positional) != 2 || positional[0] != "adopt" {
				return fmt.Errorf("usage: %s --maintenance data adopt %q", name, store.AdoptionConfirmation)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			backupPath, err := store.AdoptLegacySQLite(ctx, resolved.DB, positional[1])
			if err != nil {
				return err
			}
			database, err := store.Open(ctx, "sqlite", "", resolved.DB)
			if err != nil {
				return fmt.Errorf("adopted databases but could not initialize the audit mirror: backup at %s: %w", backupPath, err)
			}
			adoptErr := serverruntime.AdoptLegacyAuditMirror(ctx, database)
			closeErr := database.Close()
			if adoptErr != nil || closeErr != nil {
				return fmt.Errorf("adopted databases but legacy audit rows could not be copied: backup at %s: %w", backupPath, errors.Join(adoptErr, closeErr))
			}
			fmt.Printf("Data adopted successfully. Original database backup: %s\n", backupPath)
			return nil
		}
		if maintenance == "secret" {
			return runMaintenanceSecretRotation(name, resolved, positional, serverruntime.IsElevated())
		}
		return fmt.Errorf("unsupported maintenance operation %q; run %s --maintenance --help", maintenance, name)
	}
	if update != "" {
		if update == "--help" {
			printCommandHelp("update", name)
			return nil
		}
		return runUpdateCommand(name, update, resolved, positional)
	}
	if shell != "" {
		if shell == "--help" {
			printCommandHelp("shell", name)
			return nil
		}
		return runShellCommand(name, shell, positional)
	}
	return fmt.Errorf("missing command operation; run %s --help", name)
}

func normalizeUpdateArguments(args []string) []string {
	normalized := make([]string, 0, len(args)+1)
	for index, argument := range args {
		if argument == "--update" && (index+1 == len(args) || strings.HasPrefix(args[index+1], "-")) {
			normalized = append(normalized, "--update=yes")
			continue
		}
		normalized = append(normalized, argument)
	}
	return normalized
}

func restartArguments(args []string) []string {
	restarted := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--update" {
			if index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "--update=") {
			continue
		}
		if argument == "--maintenance" && index+1 < len(args) && args[index+1] == "update" {
			index++
			if index+1 < len(args) && args[index+1] == "yes" {
				index++
			}
			continue
		}
		if argument == "--maintenance=update" {
			if index+1 < len(args) && args[index+1] == "yes" {
				index++
			}
			continue
		}
		restarted = append(restarted, argument)
	}
	return restarted
}

func runUpdateCommand(name, operation string, resolved paths.Paths, positional []string) (resultErr error) {
	switch operation {
	case "branch":
		if len(positional) != 1 {
			return fmt.Errorf("usage: %s --update branch {stable|beta|devel}", name)
		}
		if err := updateClient.SetBranch(resolved.Config, positional[0]); err != nil {
			return err
		}
		branch, err := updateClient.ReadBranch(resolved.Config)
		if err != nil {
			return err
		}
		fmt.Printf("Update branch set to %s\n", branch)
		return nil
	case "", "yes", "check":
	default:
		return fmt.Errorf("unknown update operation %q; use --update --help", operation)
	}
	if len(positional) != 0 {
		return fmt.Errorf("unexpected update arguments: %s", strings.Join(positional, " "))
	}
	branch, err := updateClient.ReadBranch(resolved.Config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	release, err := updateClient.CheckForUpdate(ctx, Version, branch, BuildEpoch)
	if err != nil {
		return err
	}
	configFile, err := config.EnsureFile(resolved.Config)
	if err != nil {
		return fmt.Errorf("load update state configuration: %w", err)
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return fmt.Errorf("load update state configuration: %w", err)
	}
	stateStore, err := openConfiguredStore(ctx, cfg, resolved.Config, resolved.DB)
	if err != nil {
		return fmt.Errorf("open update state database: %w", err)
	}
	defer func() {
		if err := stateStore.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update state database: %w", err))
		}
	}()
	latestVersion, available := Version, release != nil
	if available {
		latestVersion = release.TagName
	}
	if err := stateStore.SaveUpdateCheckState(ctx, store.UpdateCheckState{Channel: branch, CurrentVersion: Version, LatestVersion: latestVersion, Available: available, CheckedAt: time.Now().UTC()}); err != nil {
		return fmt.Errorf("save update check result: %w", err)
	}
	if release == nil {
		fmt.Printf("%s is up to date on the %s channel\n", name, branch)
		return nil
	}
	if operation == "check" {
		fmt.Printf("Update available: %s (current: %s)\n", release.TagName, Version)
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable: %w", err)
	}
	if err := updateClient.Install(ctx, release, executable, Version); err != nil {
		return err
	}
	installed, serviceErr := svcmgr.Installed()
	if runtime.GOOS == "windows" && serviceErr != nil {
		return fmt.Errorf("detect Windows service installation: %w", serviceErr)
	}
	if serviceErr == nil && installed {
		if runtime.GOOS == "windows" {
			supervisorCtx, supervisorCancel := context.WithTimeout(context.Background(), 4*time.Minute)
			recovery, err := updateClient.RestartWindowsServiceForUpdate(supervisorCtx, resolved.Data, executable, updateClient.ProjectName)
			supervisorCancel()
			if err != nil {
				return fmt.Errorf("restart updated Windows service: %w", err)
			}
			if recovery.Action == "rolled_back" {
				return fmt.Errorf("update %s failed readiness and was rolled back to %s", recovery.AttemptedVersion, recovery.PreviousVersion)
			}
			if recovery.Action != "finalized" {
				return errors.New("windows service update did not reach a finalized state")
			}
			fmt.Printf("Updated %s to %s\n", name, release.TagName)
			return nil
		}
		if paths.IsPrivileged() {
			if err := updateClient.WriteUnixServiceAttempt(resolved.Data, release.TagName); err != nil {
				return fmt.Errorf("prepare system-service update restart: %w", err)
			}
		} else {
			if err := updateClient.WriteUnixUserAttempt(resolved.Data, release.TagName); err != nil {
				return fmt.Errorf("prepare per-user service update restart: %w", err)
			}
		}
		fmt.Printf("Updated %s to %s\n", name, release.TagName)
		return svcmgr.Run("restart")
	}
	if runtime.GOOS == "windows" {
		if err := updateClient.WriteWindowsUserAttempt(resolved.Data, release.TagName); err != nil {
			return fmt.Errorf("prepare per-user Windows update restart: %w", err)
		}
	}
	fmt.Printf("Updated %s to %s\n", name, release.TagName)
	return updateClient.RestartSelfWithArgs(restartArguments(os.Args[1:]))
}
