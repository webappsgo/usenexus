package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ParseIPBlockDuration accepts Go durations and human-readable hour/day values.
func ParseIPBlockDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if duration, err := time.ParseDuration(value); err == nil {
		return duration, nil
	}
	fields := strings.Fields(value)
	if len(fields) != 2 {
		return 0, errors.New("duration must be a value with a supported unit")
	}
	amount, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, errors.New("duration value must be numeric")
	}
	var unit time.Duration
	switch fields[1] {
	case "day", "days", "d":
		unit = 24 * time.Hour
	case "week", "weeks", "w":
		unit = 7 * 24 * time.Hour
	case "hour", "hours":
		unit = time.Hour
	case "minute", "minutes":
		unit = time.Minute
	case "second", "seconds":
		unit = time.Second
	default:
		return 0, errors.New("duration unit must be seconds, minutes, hours, days, or weeks")
	}
	if amount <= 0 || amount > float64((1<<63-1)/unit) {
		return 0, errors.New("duration value is out of range")
	}
	return time.Duration(amount * float64(unit)), nil
}

// ValidateIPBlockSettings checks duration controls and their ordering.
func ValidateIPBlockSettings(settings IPBlockConfig) error {
	first, err := ParseIPBlockDuration(settings.FirstDuration)
	if err != nil || first <= 0 {
		return errors.New("first IP block duration must be a positive duration")
	}
	maximum, err := ParseIPBlockDuration(settings.MaxDuration)
	if err != nil || maximum < first {
		return errors.New("maximum IP block duration must be at least the first duration")
	}
	return nil
}

// SaveIPBlockSettings persists IP block controls in server.d/security.yml.
func SaveIPBlockSettings(configPath string, settings IPBlockConfig) error {
	if err := ValidateIPBlockSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	block := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security"), "ip_block")
	setYAMLScalar(block, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	setYAMLScalar(block, "escalation", fmt.Sprint(settings.Escalation), "!!bool")
	setYAMLScalar(block, "first_duration", settings.FirstDuration, "!!str")
	setYAMLScalar(block, "max_duration", settings.MaxDuration, "!!str")
	return saveAreaDocument(configPath, "security.yml", document)
}

// SaveSecuritySettings validates and atomically persists the public security controls.
func SaveSecuritySettings(configPath string, settings SecurityConfig) error {
	if err := ValidateTokenExpirySettings(settings.Tokens); err != nil {
		return err
	}
	if err := ValidateIPBlockSettings(settings.IPBlock); err != nil {
		return err
	}
	if err := ValidateBlocklistSettings(settings.Blocklists); err != nil {
		return err
	}
	hasLockout := settings.AccountLockout.SoftLockAttempts != 0 || settings.AccountLockout.HardLockAttempts != 0 || settings.AccountLockout.PermanentLockAttempts != 0
	if hasLockout {
		if err := ValidateAccountLockoutSettings(settings.AccountLockout); err != nil {
			return err
		}
	}
	entries := make([]IPAllowlistEntry, len(settings.Allowlist))
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range settings.Allowlist {
		if utf8.RuneCountInString(entry.Description) > 200 {
			return fmt.Errorf("allowlist entry %d description exceeds 200 characters", i+1)
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.CIDR))
		if err != nil {
			if address, addressErr := netip.ParseAddr(strings.TrimSpace(entry.CIDR)); addressErr == nil {
				address = address.Unmap()
				prefix = netip.PrefixFrom(address, address.BitLen())
			} else {
				return fmt.Errorf("allowlist entry %d: enter a valid IP address or CIDR", i+1)
			}
		}
		prefix = prefix.Masked()
		if (prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16) {
			return fmt.Errorf("allowlist entry %d: ranges broader than IPv4 /8 or IPv6 /16 are not accepted", i+1)
		}
		entry.CIDR = prefix.String()
		entry.Description = strings.TrimSpace(entry.Description)
		if _, exists := seen[entry.CIDR]; exists {
			return fmt.Errorf("allowlist entry %d duplicates %s", i+1, entry.CIDR)
		}
		seen[entry.CIDR] = struct{}{}
		entries[i] = entry
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	security := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security")
	allowlist := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, entry := range entries {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLScalar(item, "cidr", entry.CIDR, "!!str")
		if entry.Description != "" {
			setYAMLScalar(item, "description", entry.Description, "!!str")
		}
		allowlist.Content = append(allowlist.Content, item)
	}
	setYAMLNode(security, "allowlist", allowlist)
	blocklists := ensureYAMLMapValue(security, "blocklists")
	setYAMLScalar(blocklists, "enabled", fmt.Sprint(settings.Blocklists.Enabled), "!!bool")
	setYAMLScalar(blocklists, "auto_update", fmt.Sprint(settings.Blocklists.AutoUpdate), "!!bool")
	setYAMLScalar(blocklists, "action", settings.Blocklists.Action, "!!str")
	setYAMLScalar(blocklists, "reject_message", settings.Blocklists.RejectMessage, "!!str")
	setYAMLScalar(blocklists, "log_blocked", fmt.Sprint(settings.Blocklists.LogBlocked), "!!bool")
	sources := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, source := range settings.Blocklists.ExtraSources {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLScalar(item, "id", source.ID, "!!str")
		setYAMLScalar(item, "type", source.Type, "!!str")
		setYAMLScalar(item, "url", source.URL, "!!str")
		setYAMLScalar(item, "format", source.Format, "!!str")
		setYAMLScalar(item, "enabled", fmt.Sprint(source.Enabled), "!!bool")
		sources.Content = append(sources.Content, item)
	}
	setYAMLNode(blocklists, "extra_sources", sources)
	ipBlock := ensureYAMLMapValue(security, "ip_block")
	setYAMLScalar(ipBlock, "enabled", fmt.Sprint(settings.IPBlock.Enabled), "!!bool")
	setYAMLScalar(ipBlock, "escalation", fmt.Sprint(settings.IPBlock.Escalation), "!!bool")
	setYAMLScalar(ipBlock, "first_duration", settings.IPBlock.FirstDuration, "!!str")
	setYAMLScalar(ipBlock, "max_duration", settings.IPBlock.MaxDuration, "!!str")
	password := ensureYAMLMapValue(security, "password")
	setYAMLScalar(password, "min_length", fmt.Sprint(settings.Password.MinLength), "!!int")
	setYAMLScalar(password, "require_uppercase", fmt.Sprint(settings.Password.RequireUppercase), "!!bool")
	setYAMLScalar(password, "require_lowercase", fmt.Sprint(settings.Password.RequireLowercase), "!!bool")
	setYAMLScalar(password, "require_number", fmt.Sprint(settings.Password.RequireNumber), "!!bool")
	setYAMLScalar(password, "require_special", fmt.Sprint(settings.Password.RequireSpecial), "!!bool")
	setYAMLScalar(password, "max_age_days", fmt.Sprint(settings.Password.MaxAgeDays), "!!int")
	setYAMLScalar(password, "history_count", fmt.Sprint(settings.Password.HistoryCount), "!!int")
	mfa := ensureYAMLMapValue(security, "mfa")
	setYAMLScalar(mfa, "enabled", fmt.Sprint(settings.MFA.Enabled), "!!bool")
	methods := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, method := range settings.MFA.Methods {
		methods.Content = append(methods.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: method})
	}
	setYAMLNode(mfa, "methods", methods)
	tokens := ensureYAMLMapValue(security, "tokens")
	setYAMLScalar(tokens, "default_expiry", settings.Tokens.DefaultExpiry, "!!str")
	setYAMLScalar(tokens, "max_expiry", settings.Tokens.MaxExpiry, "!!str")
	setYAMLScalar(tokens, "rotation_reminder", settings.Tokens.RotationReminder, "!!str")
	if hasLockout {
		lockout := ensureYAMLMapValue(security, "account_lockout")
		setYAMLScalar(lockout, "soft_lock_attempts", strconv.Itoa(settings.AccountLockout.SoftLockAttempts), "!!int")
		setYAMLScalar(lockout, "soft_lock_window", settings.AccountLockout.SoftLockWindow, "!!str")
		setYAMLScalar(lockout, "soft_lock_duration", settings.AccountLockout.SoftLockDuration, "!!str")
		setYAMLScalar(lockout, "hard_lock_attempts", strconv.Itoa(settings.AccountLockout.HardLockAttempts), "!!int")
		setYAMLScalar(lockout, "hard_lock_window", settings.AccountLockout.HardLockWindow, "!!str")
		setYAMLScalar(lockout, "hard_lock_duration", settings.AccountLockout.HardLockDuration, "!!str")
		setYAMLScalar(lockout, "permanent_lock_attempts", strconv.Itoa(settings.AccountLockout.PermanentLockAttempts), "!!int")
		setYAMLScalar(lockout, "permanent_lock_window", settings.AccountLockout.PermanentLockWindow, "!!str")
	}
	return saveAreaDocument(configPath, "security.yml", document)
}

func ValidateAccountLockoutSettings(settings AccountLockoutConfig) error {
	if settings.SoftLockAttempts < 1 || settings.SoftLockAttempts >= settings.HardLockAttempts || settings.HardLockAttempts >= settings.PermanentLockAttempts || settings.PermanentLockAttempts > 1000 {
		return errors.New("account lockout thresholds must increase from soft to hard to permanent and remain at most 1000")
	}
	softWindow, err := ParseIPBlockDuration(settings.SoftLockWindow)
	if err != nil {
		return fmt.Errorf("soft lock window: %w", err)
	}
	hardWindow, err := ParseIPBlockDuration(settings.HardLockWindow)
	if err != nil {
		return fmt.Errorf("hard lock window: %w", err)
	}
	permanentWindow, err := ParseIPBlockDuration(settings.PermanentLockWindow)
	if err != nil {
		return fmt.Errorf("permanent lock window: %w", err)
	}
	softDuration, err := ParseIPBlockDuration(settings.SoftLockDuration)
	if err != nil {
		return fmt.Errorf("soft lock duration: %w", err)
	}
	hardDuration, err := ParseIPBlockDuration(settings.HardLockDuration)
	if err != nil {
		return fmt.Errorf("hard lock duration: %w", err)
	}
	if softWindow > hardWindow || hardWindow > permanentWindow || softDuration > softWindow || hardDuration > hardWindow || permanentWindow > 365*24*time.Hour {
		return errors.New("account lockout windows and durations are inconsistent or exceed one year")
	}
	return nil
}
