package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

var shellCommands = []string{"--help", "--version", "--status", "--shell", "--service", "--maintenance", "--update", "--mode", "--config", "--data", "--cache", "--log", "--backup", "--pid", "--address", "--port", "--baseurl", "--daemon", "--debug", "--color", "--lang"}

func runShellCommand(binaryName, operation string, positional []string) error {
	if len(positional) > 1 {
		return fmt.Errorf("too many shell arguments; run %s --shell --help", binaryName)
	}
	shellName := ""
	if len(positional) == 1 {
		shellName = positional[0]
	}
	shellName, err := resolveShellName(shellName)
	if err != nil {
		return fmt.Errorf("%w; run %s --shell --help", err, binaryName)
	}
	switch operation {
	case "completions":
		contents, err := shellCompletionScript(binaryName, shellName)
		if err != nil {
			return err
		}
		_, err = fmt.Print(contents)
		return err
	case "init":
		return printShellInit(binaryName, shellName)
	default:
		return fmt.Errorf("unknown shell operation %q; run %s --shell --help", operation, binaryName)
	}
}

func resolveShellName(shellName string) (string, error) {
	if shellName == "" {
		shellName = os.Getenv("SHELL")
		if shellName == "" {
			return "", fmt.Errorf("cannot detect shell; provide one of bash, zsh, fish, sh, dash, ksh, powershell, or pwsh")
		}
		shellName = filepath.Base(shellName)
	}
	switch shellName {
	case "bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh":
		return shellName, nil
	default:
		return "", fmt.Errorf("unsupported shell %q; supported shells are bash, zsh, fish, sh, dash, ksh, powershell, and pwsh", shellName)
	}
}

func shellCompletionScript(binaryName, shellName string) (string, error) {
	commandList := strings.Join(shellCommands, " ")
	switch shellName {
	case "bash":
		return fmt.Sprintf("complete -W %s %s\n", strconv.Quote(commandList), posixShellQuote(binaryName)), nil
	case "zsh":
		return fmt.Sprintf("#compdef %s\n_arguments '*:command:(%s)'\n", binaryName, commandList), nil
	case "fish":
		return fmt.Sprintf("complete -c %s -f -a %s\n", fishQuote(binaryName), fishQuote(commandList)), nil
	case "powershell", "pwsh":
		quotedCommands := make([]string, 0, len(shellCommands))
		for _, command := range shellCommands {
			quotedCommands = append(quotedCommands, powershellQuote(command))
		}
		return fmt.Sprintf("Register-ArgumentCompleter -CommandName %s -ScriptBlock { param($wordToComplete, $commandAst, $cursorPosition); @(%s) | Where-Object { $_.StartsWith($wordToComplete) } }\n", powershellQuote(binaryName), strings.Join(quotedCommands, ",")), nil
	case "sh", "dash", "ksh":
		return "", fmt.Errorf("%s does not provide a programmable completion interface", shellName)
	default:
		return "", fmt.Errorf("unsupported shell %q", shellName)
	}
}

func posixShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func fishQuote(value string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(value, "\\", "\\\\"), "'", "\\'") + "'"
}

func printShellInit(binaryName, shellName string) error {
	quotedBinary := strconv.Quote(binaryName)
	switch shellName {
	case "fish":
		_, err := fmt.Printf("source (%s --shell completions fish | psub)\n", quotedBinary)
		return err
	case "powershell", "pwsh":
		_, err := fmt.Printf("Invoke-Expression (& %s --shell completions %s)\n", powershellQuote(binaryName), shellName)
		return err
	case "sh", "dash", "ksh":
		_, err := fmt.Printf("# %s: %s has no programmable completion, nothing to load\n", binaryName, shellName)
		return err
	default:
		_, err := fmt.Printf("eval \"$(%s --shell completions %s)\"\n", quotedBinary, shellName)
		return err
	}
}

func powershellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func shellHelp(binaryName string) string {
	return strings.ReplaceAll(`Shell integration commands:

completions [SHELL]                   - Print shell completion script
                                        Auto-detects shell if SHELL omitted
                                        Supported: bash, zsh, fish, powershell, pwsh
init [SHELL]                          - Print shell init command for eval
                                        Auto-detects shell if SHELL omitted

Usage:
  usenexus --shell init >> ~/.bashrc
  eval "$(usenexus --shell init)"
  usenexus --shell completions bash > /etc/bash_completion.d/usenexus
`, "usenexus", binaryName)
}

func maintenanceHelp(binaryName string) string {
	help := strings.ReplaceAll(`Maintenance commands:

backup [file] [options]               - Create and verify a full backup
  --include-ssl                       - Include the complete config ssl/ directory
  --include-data                      - Include the data directory
  --password <value>                  - Encrypt the backup with this password
backup test [file]                    - Verify a backup and its incremental base
restore [backup-file]                 - Verify and restore a backup (typed confirmation required)
update [cmd]                          - Manage updates
mode <mode>                           - Set application mode
setup                                 - {setup_help}
setup-token                           - Rotate a pending setup token (root + TTY only)
secret rotate installation_secret   - Rotate the installation secret (root or operator token)
data adopt "ADOPT EXISTING DATA"     - One-time split of a pre-template combined SQLite database

Examples:
  usenexus --maintenance backup
  usenexus --maintenance backup test
  usenexus --maintenance restore
  usenexus --maintenance update check
  usenexus --maintenance mode development
  usenexus --maintenance setup
  usenexus --maintenance setup-token
  usenexus --maintenance secret rotate installation_secret --confirm installation_secret --reason "planned key replacement"
  usenexus --maintenance data adopt "ADOPT EXISTING DATA"
`, "usenexus", binaryName)
	return strings.ReplaceAll(help, "{setup_help}", i18n.Translate(maintenanceHelpLanguage, "cli.setup_help"))
}

func updateHelp(binaryName string) string {
	return strings.ReplaceAll(`Update management:

check                                 - Check for available updates
yes                                   - Download and install update
branch <name>                         - Switch update branch (stable|beta|devel)

Examples:
  usenexus --update check
  usenexus --update yes
  usenexus --update branch beta
`, "usenexus", binaryName)
}
