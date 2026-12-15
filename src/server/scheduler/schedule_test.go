package scheduler

import (
	"testing"
	"time"
)

func TestParseScheduleAndNext(t *testing.T) {
	zone := time.FixedZone("EST", -5*60*60)
	testCases := []struct {
		name       string
		expression string
		after      time.Time
		want       time.Time
	}{
		{name: "daily cron", expression: "0 2 * * *", after: time.Date(2026, 1, 2, 2, 0, 0, 0, zone), want: time.Date(2026, 1, 3, 2, 0, 0, 0, zone)},
		{name: "cron list and range", expression: "15 8-10 * * 1,3", after: time.Date(2026, 6, 2, 9, 20, 0, 0, zone), want: time.Date(2026, 6, 3, 8, 15, 0, 0, zone)},
		{name: "Sunday cron alias", expression: "0 0 * * 7", after: time.Date(2026, 6, 2, 0, 0, 0, 0, zone), want: time.Date(2026, 6, 7, 0, 0, 0, 0, zone)},
		{name: "day of month or weekday", expression: "0 0 1 * 1", after: time.Date(2026, 6, 2, 0, 0, 0, 0, zone), want: time.Date(2026, 6, 8, 0, 0, 0, 0, zone)},
		{name: "hourly macro", expression: "@hourly", after: time.Date(2026, 1, 1, 12, 1, 0, 0, zone), want: time.Date(2026, 1, 1, 13, 0, 0, 0, zone)},
		{name: "minute interval", expression: "@every 15m", after: time.Date(2026, 1, 1, 12, 1, 0, 0, zone), want: time.Date(2026, 1, 1, 12, 16, 0, 0, zone)},
		{name: "hour interval", expression: "@every 2h", after: time.Date(2026, 1, 1, 12, 1, 0, 0, zone), want: time.Date(2026, 1, 1, 14, 1, 0, 0, zone)},
		{name: "seconds interval", expression: "@every 30s", after: time.Date(2026, 1, 1, 12, 1, 0, 0, zone), want: time.Date(2026, 1, 1, 12, 1, 30, 0, zone)},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			schedule, err := ParseSchedule(testCase.expression)
			if err != nil {
				t.Fatal(err)
			}
			if got := schedule.Next(testCase.after); !got.Equal(testCase.want) {
				t.Fatalf("next run = %s, want %s", got, testCase.want)
			}
		})
	}
}

func TestParseScheduleRejectsInvalidExpressions(t *testing.T) {
	for _, expression := range []string{"", "* * * *", "60 * * * *", "0 25 * * *", "0 0 * * 8", "*/0 * * * *", "@every 0m", "@every 5x", "@unknown"} {
		t.Run(expression, func(t *testing.T) {
			if _, err := ParseSchedule(expression); err == nil {
				t.Fatalf("ParseSchedule(%q) succeeded", expression)
			}
		})
	}
}
