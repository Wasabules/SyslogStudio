package i18n

// weekdays are the days as each language names them, Sunday first, which the
// webview has the browser say.
var weekdays = map[string][7]string{
	"en": {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"},
	"fr": {"dimanche", "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi"},
	"de": {"Sonntag", "Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag"},
	"es": {"domingo", "lunes", "martes", "miércoles", "jueves", "viernes", "sábado"},
	"pt": {"domingo", "segunda-feira", "terça-feira", "quarta-feira", "quinta-feira", "sexta-feira", "sábado"},
	"it": {"domenica", "lunedì", "martedì", "mercoledì", "giovedì", "venerdì", "sabato"},
	"ja": {"日曜日", "月曜日", "火曜日", "水曜日", "木曜日", "金曜日", "土曜日"},
	"zh": {"星期日", "星期一", "星期二", "星期三", "星期四", "星期五", "星期六"},
}

// Weekdays are the names of the days in a language, Sunday first.
func Weekdays(locale string) []string {
	days, ok := weekdays[locale]
	if !ok {
		days = weekdays["en"]
	}
	return days[:]
}

// Language is one this window speaks, by its own name.
type Language struct{ Code, Name string }

// Languages are the interface's, as frontend/src/lib/i18n/index.ts lists them.
var Languages = []Language{
	{"en", "English"}, {"fr", "Français"}, {"de", "Deutsch"}, {"es", "Español"},
	{"pt", "Português"}, {"it", "Italiano"}, {"ja", "日本語"}, {"zh", "中文"},
}
