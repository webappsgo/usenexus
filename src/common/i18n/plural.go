package i18n

func pluralCategory(lang string, count int) string {
	if count < 0 {
		count = -count
	}
	switch NormalizeLanguage(lang) {
	case "ar":
		switch {
		case count == 0:
			return "zero"
		case count == 1:
			return "one"
		case count == 2:
			return "two"
		case count%100 >= 3 && count%100 <= 10:
			return "few"
		case count%100 >= 11 && count%100 <= 99:
			return "many"
		default:
			return "other"
		}
	case "fr":
		if count == 0 || count == 1 {
			return "one"
		}
	case "it":
		if count == 1 {
			return "one"
		}
		if count > 0 && count%1_000_000 == 0 {
			return "many"
		}
	case "en", "es", "de":
		if count == 1 {
			return "one"
		}
	}
	return "other"
}
