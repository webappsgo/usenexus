//go:build gui && (linux || darwin || windows)

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gogpu/gg"
	_ "github.com/gogpu/gg/gpu"
	"github.com/gogpu/gg/integration/ggcanvas"
	"github.com/gogpu/gogpu"
	"github.com/gogpu/ui/app"
	"github.com/gogpu/ui/core/button"
	"github.com/gogpu/ui/core/textfield"
	"github.com/gogpu/ui/primitives"
	"github.com/gogpu/ui/render"
	"github.com/gogpu/ui/state"
	"github.com/gogpu/ui/theme/material3"
	"github.com/gogpu/ui/widget"
	"github.com/webappsgo/usenexus/src/client/tui"
)

type guiAction struct {
	label   string
	command string
}

func nativeGUIAvailable() bool {
	if os.Getenv("TERM") == "dumb" || os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CONNECTION") != "" || os.Getenv("MOSH") != "" || os.Getenv("container") != "" {
		return false
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return false
	}
	switch runtime.GOOS {
	case "linux":
		return os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != ""
	case "darwin", "windows":
		return true
	default:
		return false
	}
}

func launchNativeGUI(options tui.Options, saveServer func(string) error) error {
	if options.Timeout <= 0 {
		options.Timeout = 30 * time.Second
	}
	window := gogpu.NewApp(gogpu.DefaultConfig().WithTitle("usenexus CLI").WithSize(1100, 760))
	materialTheme := material3.New(widget.Hex(0x6750A4))
	uiApp := app.New(
		app.WithWindowProvider(window),
		app.WithPlatformProvider(window),
		app.WithEventSource(window.EventSource()),
	)
	commandInput := ""
	serverInput := strings.TrimRight(options.Server, "/")
	result := state.NewSignal("Choose a command. Enter any command arguments in the input field.")
	commandField := textfield.New(
		textfield.Placeholder("Command arguments, such as comp.example or user_id=..."),
		textfield.OnChange(func(value string) { commandInput = value }),
	)
	serverField := textfield.New(
		textfield.Placeholder("https://server.example"),
		textfield.OnChange(func(value string) { serverInput = strings.TrimSpace(value) }),
	)
	actions := [][]guiAction{
		{{"API root", "api"}, {"Server status", "status"}, {"List groups", "groups list"}, {"Show group", "groups show"}, {"Create group", "groups create"}, {"Update group", "groups update"}, {"Delete group", "groups delete"}, {"Group articles", "groups articles"}},
		{{"Search articles", "articles search"}, {"Show article", "articles show"}, {"Cancel article", "articles cancel"}, {"List tokens", "tokens list"}, {"Create token", "tokens create"}, {"Revoke token", "tokens revoke"}},
		{{"List peers", "peers list"}, {"Show peer", "peers show"}, {"Add peer", "peers create"}, {"Update peer", "peers update"}, {"Delete peer", "peers delete"}, {"Test peer", "peers test"}},
		{{"List subscribers", "subscribers list"}, {"Add subscriber", "subscribers add"}, {"Invite subscriber by email", "subscribers invite"}, {"Import subscribers CSV", "subscribers import"}, {"Set delivery mode", "subscribers mode"}, {"Remove subscriber", "subscribers remove"}, {"Moderation queue", "moderation list"}, {"Approve article", "moderation approve"}, {"Reject article", "moderation reject"}, {"Hold sender", "moderation hold"}, {"Unhold sender", "moderation unhold"}},
		{{"List users", "users list"}, {"Invite user", "users invite"}, {"Suspend user", "users suspend"}, {"Unsuspend user", "users unsuspend"}, {"List organizations", "orgs list"}, {"Show organization", "orgs show"}, {"Create organization", "orgs create"}, {"Delete organization", "orgs delete"}},
		{{"List organization members", "orgs members"}, {"Add organization member", "orgs member-add"}, {"Change member role", "orgs member-role"}, {"Remove organization member", "orgs member-remove"}, {"List webhooks", "webhooks list"}, {"Add webhook", "webhooks add"}, {"Show webhook", "webhooks show"}, {"Webhook delivery logs", "webhooks logs"}, {"Enable webhook", "webhooks enable"}, {"Disable webhook", "webhooks disable"}, {"Delete webhook", "webhooks delete"}, {"Audit log", "audit list"}, {"Search audit log", "audit search"}, {"Export audit log", "audit export"}, {"Reload server configuration", "config reload"}},
	}
	columns := make([]*primitives.BoxWidget, 0, len(actions))
	for _, column := range actions {
		buttons := make([]widget.Widget, 0, len(column))
		for _, action := range column {
			current := action
			buttons = append(buttons, button.New(
				button.TextOpt(current.label),
				button.OnClick(func() {
					parsed, err := url.Parse(strings.TrimSpace(serverInput))
					if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
						result.Set("Enter a valid http:// or https:// server URL without embedded credentials.")
						return
					}
					serverInput = strings.TrimRight(parsed.String(), "/")
					if options.ValidateServer != nil {
						if err := options.ValidateServer(serverInput); err != nil {
							result.Set("Server validation failed: " + err.Error())
							return
						}
					}
					if saveServer != nil {
						if err := saveServer(serverInput); err != nil {
							result.Set("Could not save server URL: " + err.Error())
							return
						}
					}
					args, err := splitGUIArgs(strings.TrimSpace(current.command + " " + commandInput))
					if err != nil {
						result.Set(err.Error())
						return
					}
					command, err := resolveCommand(args)
					if err != nil {
						result.Set(err.Error())
						return
					}
					command.lang = options.Lang
					if command.authRequired && options.Token == "" {
						result.Set("Authentication is required. Configure a token before running this command.")
						return
					}
					if options.UserContext != "" && !command.serverAdmin {
						contextName := strings.TrimLeft(options.UserContext, "@+")
						if targetType(options.UserContext) == "org" {
							command.path = "/orgs/" + url.PathEscape(contextName) + command.path
						} else {
							command.path = "/users/" + url.PathEscape(contextName) + command.path
						}
					}
					client := &http.Client{Timeout: options.Timeout}
					body, status, err := doRequest(client, serverInput, command, options.Token, options.Retry, options.APIVersion)
					if err != nil {
						result.Set(err.Error())
						return
					}
					if status < 200 || status >= 300 {
						var envelope struct {
							Message string `json:"message"`
						}
						if json.Unmarshal(body, &envelope) == nil && envelope.Message != "" {
							result.Set(envelope.Message)
						} else {
							result.Set(fmt.Sprintf("Request failed with HTTP %d.", status))
						}
						return
					}
					var formatted bytes.Buffer
					if json.Indent(&formatted, body, "", "  ") == nil {
						result.Set(formatted.String())
					} else {
						result.Set(string(body))
					}
				}),
				button.PainterOpt(material3.ButtonPainter{Theme: materialTheme}),
			))
		}
		columns = append(columns, primitives.Box(buttons...).Gap(8))
	}
	uiApp.SetRoot(primitives.Box(
		primitives.Text("usenexus administration").FontSize(24).Bold(),
		primitives.Text("Set a server URL and enter command arguments before selecting an action."),
		serverField,
		commandField,
		button.New(button.TextOpt("Save server URL"), button.OnClick(func() {
			parsed, err := url.Parse(strings.TrimSpace(serverInput))
			if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Scheme != "http" && parsed.Scheme != "https" {
				result.Set("Enter a valid http:// or https:// server URL without embedded credentials.")
				return
			}
			serverInput = strings.TrimRight(parsed.String(), "/")
			if options.ValidateServer != nil {
				if err := options.ValidateServer(serverInput); err != nil {
					result.Set("Server validation failed: " + err.Error())
					return
				}
			}
			if saveServer != nil {
				if err := saveServer(serverInput); err != nil {
					result.Set("Could not save server URL: " + err.Error())
					return
				}
			}
			result.Set("Server URL saved.")
		}), button.PainterOpt(material3.ButtonPainter{Theme: materialTheme})),
		primitives.HBox(columns...).Gap(12),
		primitives.Text("").ContentSignal(result).FontSize(14),
	).Padding(24).Gap(12))
	var canvas *ggcanvas.Canvas
	window.OnDraw(func(dc *gogpu.Context) {
		width, height := dc.Width(), dc.Height()
		if width <= 0 || height <= 0 {
			return
		}
		if canvas == nil {
			provider := window.GPUContextProvider()
			if provider == nil {
				return
			}
			var err error
			canvas, err = ggcanvas.New(provider, width, height)
			if err != nil {
				result.Set("GUI renderer initialization failed: " + err.Error())
				return
			}
		}
		uiApp.Frame()
		canvasWidth, canvasHeight := canvas.Size()
		if canvasWidth != width || canvasHeight != height {
			if err := canvas.Resize(width, height); err != nil {
				result.Set("GUI resize failed: " + err.Error())
			}
			canvasWidth, canvasHeight = canvas.Size()
		}
		surface := dc.SurfaceView()
		surfaceWidth, surfaceHeight := dc.SurfaceSize()
		canvas.Draw(func(context *gg.Context) {
			context.SetRGBA(0.96, 0.96, 0.98, 1)
			context.DrawRectangle(0, 0, float64(canvasWidth), float64(canvasHeight))
			context.Fill()
			uiApp.Window().DrawTo(render.NewCanvas(context, canvasWidth, canvasHeight))
		})
		if err := canvas.RenderDirect(surface, surfaceWidth, surfaceHeight); err != nil {
			result.Set("GUI rendering failed: " + err.Error())
		}
	})
	window.OnClose(func() { gg.CloseAccelerator() })
	if err := window.Run(); err != nil {
		return fmt.Errorf("run native GUI: %w", err)
	}
	return nil
}

func splitGUIArgs(input string) ([]string, error) {
	args := make([]string, 0)
	var current strings.Builder
	quote := rune(0)
	escaped := false
	started := false
	for _, character := range input {
		if escaped {
			current.WriteRune(character)
			escaped = false
			started = true
			continue
		}
		if character == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			} else {
				current.WriteRune(character)
			}
			started = true
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
			started = true
			continue
		}
		if character == ' ' || character == '\t' || character == '\n' {
			if started {
				args = append(args, current.String())
				current.Reset()
				started = false
			}
			continue
		}
		current.WriteRune(character)
		started = true
	}
	if escaped || quote != 0 {
		return nil, errors.New("command arguments contain an unfinished escape or quote")
	}
	if started {
		args = append(args, current.String())
	}
	return args, nil
}
