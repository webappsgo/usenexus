package logdelivery

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

func formatRFC5424(facility, appName string, record event) string {
	facilityID := syslogFacilityID(facility)
	severity := syslogSeverity(record.Level)
	if category, ok := record.Fields["category"].(string); ok && category == "security" && severity > 4 {
		severity = 4
	}
	priority := facilityID*8 + severity
	timestamp := "-"
	if !record.Time.IsZero() {
		timestamp = record.Time.UTC().Format(time.RFC3339Nano)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" || strings.ContainsAny(hostname, " \t\r\n[]") {
		hostname = "-"
	}
	message, err := json.Marshal(record)
	if err != nil {
		message = []byte(`{"msg":"log encoding failed"}`)
	}
	for _, character := range message {
		if character >= 0x80 {
			message = append([]byte{0xef, 0xbb, 0xbf}, message...)
			break
		}
	}
	structuredData := "[usenexus category=\"application\"]"
	if category, ok := record.Fields["category"].(string); ok && category != "" {
		structuredData = "[usenexus category=\"" + escapeStructuredValue(category) + "\"]"
	}
	return fmt.Sprintf("<%d>1 %s %s %s %d USENEXUS %s %s", priority, timestamp, hostname, appName, os.Getpid(), structuredData, message)
}

func escapeStructuredValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return strings.ReplaceAll(value, "]", `\]`)
}

func syslogSeverity(level string) int {
	switch strings.ToUpper(level) {
	case "ERROR", "FATAL":
		return 3
	case "WARN", "WARNING":
		return 4
	case "INFO":
		return 6
	default:
		return 7
	}
}

func syslogFacilityID(value string) int {
	ids := map[string]int{
		"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4,
		"syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9,
		"authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13,
		"alert": 14, "clock": 15, "local0": 16, "local1": 17,
		"local2": 18, "local3": 19, "local4": 20, "local5": 21,
		"local6": 22, "local7": 23,
	}
	return ids[value]
}
