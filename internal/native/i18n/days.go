package i18n

import (
	"fmt"
	"time"
)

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

// shortDays head a calendar's columns, Sunday first.
var shortDays = map[string][7]string{
	"en": {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"},
	"fr": {"dim", "lun", "mar", "mer", "jeu", "ven", "sam"},
	"de": {"So", "Mo", "Di", "Mi", "Do", "Fr", "Sa"},
	"es": {"dom", "lun", "mar", "mié", "jue", "vie", "sáb"},
	"pt": {"dom", "seg", "ter", "qua", "qui", "sex", "sáb"},
	"it": {"dom", "lun", "mar", "mer", "gio", "ven", "sab"},
	"ja": {"日", "月", "火", "水", "木", "金", "土"},
	"zh": {"日", "一", "二", "三", "四", "五", "六"},
}

// ShortWeekdays are the names of the days as a calendar's columns carry them,
// Sunday first.
func ShortWeekdays(locale string) [7]string {
	if days, ok := shortDays[locale]; ok {
		return days
	}
	return shortDays["en"]
}

// FirstWeekday is the day a calendar's weeks start on where the language is
// mostly spoken.
func FirstWeekday(locale string) time.Weekday {
	switch locale {
	case "en", "pt", "ja":
		return time.Sunday
	}
	return time.Monday
}

var months = map[string][12]string{
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	"de": {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"},
	"es": {"enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"},
	"pt": {"janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"},
	"it": {"gennaio", "febbraio", "marzo", "aprile", "maggio", "giugno", "luglio", "agosto", "settembre", "ottobre", "novembre", "dicembre"},
}

// Month is a month and its year, as a calendar is headed.
func Month(locale string, t time.Time) string {
	switch locale {
	case "ja", "zh":
		return fmt.Sprintf("%d年%d月", t.Year(), int(t.Month()))
	case "es", "pt":
		return fmt.Sprintf("%s de %d", months[locale][t.Month()-1], t.Year())
	}
	names, ok := months[locale]
	if !ok {
		names = months["en"]
	}
	return fmt.Sprintf("%s %d", names[t.Month()-1], t.Year())
}

// Language is one this window speaks, by its own name.
type Language struct{ Code, Name string }

// Languages are the interface's, as frontend/src/lib/i18n/index.ts lists them.
var Languages = []Language{
	{"en", "English"}, {"fr", "Français"}, {"de", "Deutsch"}, {"es", "Español"},
	{"pt", "Português"}, {"it", "Italiano"}, {"ja", "日本語"}, {"zh", "中文"},
}
