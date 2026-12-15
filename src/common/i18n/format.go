package i18n

import (
	"strings"
	"time"

	"golang.org/x/text/currency"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"golang.org/x/text/number"
)

// FormatDate formats a date using the locale's Go reference-time layout.
func FormatDate(value time.Time, lang string, zone ...*time.Location) string {
	formatted := localTime(value, zone).Format(formatPattern(lang, "date", "01/02/2006"))
	return localizeDateTimeText(formatted, lang)
}

// FormatTime formats a clock time and substitutes locale day-period and digits.
func FormatTime(value time.Time, lang string, zone ...*time.Location) string {
	lang = NormalizeLanguage(lang)
	formatted := localTime(value, zone).Format(formatPattern(lang, "time", "3:04 PM"))
	return localizeDateTimeText(formatted, lang)
}

// FormatDateTime formats a date and time using the locale's combined layout.
func FormatDateTime(value time.Time, lang string, zone ...*time.Location) string {
	lang = NormalizeLanguage(lang)
	formatted := localTime(value, zone).Format(formatPattern(lang, "datetime", "01/02/2006 3:04 PM"))
	return localizeDateTimeText(formatted, lang)
}

// FormatTimeInZone renders the locale's complete date and time in an explicit zone.
func FormatTimeInZone(value time.Time, lang string, zone *time.Location) string {
	if zone == nil {
		zone = time.UTC
	}
	return FormatDateTime(value, lang, zone)
}

func localTime(value time.Time, zone []*time.Location) time.Time {
	if len(zone) > 0 && zone[0] != nil {
		return value.In(zone[0])
	}
	return value.In(time.Local)
}

func formatPattern(lang, key, fallback string) string {
	if value, ok := locales[NormalizeLanguage(lang)].Messages["format."+key]; ok {
		return value
	}
	return fallback
}

func localizeDateTimeText(value, lang string) string {
	lang = NormalizeLanguage(lang)
	if am, ok := locales[lang].Messages["format.am"]; ok {
		value = strings.ReplaceAll(value, "AM", am)
	}
	if pm, ok := locales[lang].Messages["format.pm"]; ok {
		value = strings.ReplaceAll(value, "PM", pm)
	}
	if digits, ok := locales[lang].Messages["format.digits"]; ok && len([]rune(digits)) == 10 {
		var output strings.Builder
		for _, character := range value {
			if character >= '0' && character <= '9' {
				output.WriteRune([]rune(digits)[character-'0'])
			} else {
				output.WriteRune(character)
			}
		}
		return output.String()
	}
	return value
}

// FormatNumber formats a decimal using the requested locale.
func FormatNumber(value float64, lang string) string {
	return message.NewPrinter(language.MustParse(NormalizeLanguage(lang))).Sprintf("%.2f", value)
}

// FormatCurrency formats a currency amount using CLDR locale conventions.
func FormatCurrency(value float64, currencyCode, lang string) string {
	unit, err := currency.ParseISO(strings.ToUpper(strings.TrimSpace(currencyCode)))
	if err != nil {
		return message.NewPrinter(language.MustParse(NormalizeLanguage(lang))).Sprintf("%.2f %s", value, strings.ToUpper(currencyCode))
	}
	return message.NewPrinter(language.MustParse(NormalizeLanguage(lang))).Sprintf("%v", currency.Symbol(unit.Amount(value)))
}

// FormatPercent formats a ratio (0.455 means 45.5%) using CLDR conventions.
func FormatPercent(value float64, lang string) string {
	return message.NewPrinter(language.MustParse(NormalizeLanguage(lang))).Sprintf("%v", number.Percent(value, number.MaxFractionDigits(1)))
}
