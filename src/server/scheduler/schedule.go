package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

type Schedule struct {
	interval time.Duration
	minute   field
	hour     field
	day      field
	month    field
	weekday  field
	dayAny   bool
	weekAny  bool
}

type field struct {
	values map[int]bool
	any    bool
}

func ParseSchedule(expression string) (Schedule, error) {
	expression = strings.TrimSpace(expression)
	switch expression {
	case "@hourly":
		expression = "0 * * * *"
	case "@daily":
		expression = "0 0 * * *"
	case "@weekly":
		expression = "0 0 * * 0"
	case "@monthly":
		expression = "0 0 1 * *"
	}
	if strings.HasPrefix(expression, "@every ") {
		value := strings.TrimSpace(strings.TrimPrefix(expression, "@every "))
		if len(value) < 2 || (value[len(value)-1] != 's' && value[len(value)-1] != 'm' && value[len(value)-1] != 'h') {
			return Schedule{}, fmt.Errorf("unsupported interval %q: use seconds, minutes, or hours", value)
		}
		amount, err := strconv.Atoi(value[:len(value)-1])
		if err != nil || amount <= 0 {
			return Schedule{}, fmt.Errorf("invalid schedule interval %q", value)
		}
		unit := time.Minute
		if value[len(value)-1] == 's' {
			unit = time.Second
		} else if value[len(value)-1] == 'h' {
			unit = time.Hour
		}
		interval := time.Duration(amount) * unit
		if interval <= 0 {
			return Schedule{}, fmt.Errorf("schedule interval %q is too large", value)
		}
		return Schedule{interval: interval}, nil
	}
	parts := strings.Fields(expression)
	if len(parts) != 5 {
		return Schedule{}, fmt.Errorf("cron schedule must have five fields")
	}
	limits := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	fields := make([]field, len(parts))
	for index, part := range parts {
		parsed, err := parseField(part, limits[index][0], limits[index][1])
		if err != nil {
			return Schedule{}, fmt.Errorf("cron field %d: %w", index+1, err)
		}
		fields[index] = parsed
	}
	if fields[4].values[7] {
		fields[4].values[0] = true
		delete(fields[4].values, 7)
	}
	return Schedule{minute: fields[0], hour: fields[1], day: fields[2], month: fields[3], weekday: fields[4], dayAny: fields[2].any, weekAny: fields[4].any}, nil
}

func (schedule Schedule) Next(after time.Time) time.Time {
	if schedule.interval > 0 {
		return after.Add(schedule.interval)
	}
	candidate := after.Truncate(time.Minute).Add(time.Minute)
	limit := candidate.AddDate(6, 0, 0)
	for candidate.Before(limit) {
		if schedule.matches(candidate) {
			return candidate
		}
		candidate = candidate.Add(time.Minute)
	}
	return time.Time{}
}

func (schedule Schedule) matches(candidate time.Time) bool {
	if !schedule.minute.values[candidate.Minute()] || !schedule.hour.values[candidate.Hour()] || !schedule.month.values[int(candidate.Month())] {
		return false
	}
	dayMatches := schedule.day.values[candidate.Day()]
	weekMatches := schedule.weekday.values[int(candidate.Weekday())]
	if !schedule.dayAny && !schedule.weekAny {
		return dayMatches || weekMatches
	}
	return (schedule.dayAny || dayMatches) && (schedule.weekAny || weekMatches)
}

func parseField(value string, min, max int) (field, error) {
	parsed := field{values: make(map[int]bool), any: value == "*"}
	for _, entry := range strings.Split(value, ",") {
		base, stepText, hasStep := strings.Cut(entry, "/")
		step := 1
		if hasStep {
			parsedStep, err := strconv.Atoi(stepText)
			if err != nil || parsedStep < 1 {
				return field{}, fmt.Errorf("invalid step %q", stepText)
			}
			step = parsedStep
		}
		start, end := min, max
		if base != "*" {
			bounds := strings.Split(base, "-")
			if len(bounds) > 2 {
				return field{}, fmt.Errorf("invalid range %q", base)
			}
			var err error
			start, err = strconv.Atoi(bounds[0])
			if err != nil {
				return field{}, fmt.Errorf("invalid value %q", bounds[0])
			}
			end = start
			if len(bounds) == 2 {
				end, err = strconv.Atoi(bounds[1])
				if err != nil {
					return field{}, fmt.Errorf("invalid value %q", bounds[1])
				}
			}
		}
		if start < min || end > max || start > end || (hasStep && base != "*" && !strings.Contains(base, "-")) {
			return field{}, fmt.Errorf("value %q is outside %d-%d or has an invalid step", entry, min, max)
		}
		for current := start; current <= end; current += step {
			parsed.values[current] = true
		}
	}
	if len(parsed.values) == 0 {
		return field{}, fmt.Errorf("field %q matches no values", value)
	}
	return parsed, nil
}
