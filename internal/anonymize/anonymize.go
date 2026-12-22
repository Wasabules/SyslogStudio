// Package anonymize makes a screenshot shareable: it replaces identifying
// values with stable stand-ins, everywhere a message is shown. It is the
// webview's lib/redact.ts, and both are held to testdata/cases.json.
//
// Each distinct value gets its own stand-in, kept for the session: that three
// hosts were involved, or that one address appears twice, is what makes a
// screenshot worth sharing, and "[redacted]" everywhere would hide it.
//
// For what is shown only. Nothing received or stored is changed.
package anonymize

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mapping is the stand-ins given so far. It is not for several goroutines at
// once: the window's belongs to the one that draws.
type Mapping struct {
	host, ipv4, ipv6, user, domain, mac, email map[string]string
}

// New is a mapping with no stand-in given yet.
func New() *Mapping {
	return &Mapping{
		host: map[string]string{}, ipv4: map[string]string{}, ipv6: map[string]string{}, user: map[string]string{},
		domain: map[string]string{}, mac: map[string]string{}, email: map[string]string{},
	}
}

func assign(m map[string]string, key string, fake func(n int) string) string {
	if v, ok := m[key]; ok {
		return v
	}
	v := fake(len(m) + 1)
	m[key] = v
	return v
}

// docRanges are the three ranges RFC 5737 keeps for documentation: addresses
// that are unmistakably not a real host's.
var docRanges = []string{"192.0.2", "198.51.100", "203.0.113"}

func fakeIPv4(n int) string {
	return docRanges[(n-1)/254%len(docRanges)] + "." + strconv.Itoa((n-1)%254+1)
}

func fakeIPv6(n int) string   { return "2001:db8::" + strconv.FormatInt(int64(n), 16) }
func fakeHost(n int) string   { return fmt.Sprintf("host-%02d", n) }
func fakeUser(n int) string   { return fmt.Sprintf("user-%02d", n) }
func fakeDomain(n int) string { return fmt.Sprintf("example-%02d.invalid", n) }
func fakeEmail(n int) string  { return fmt.Sprintf("user-%02d@example.invalid", n) }
func fakeMAC(n int) string {
	return fmt.Sprintf("02:00:00:%02d:%02d:%02d", n/65536%256, n/256%256, n%256)
}

// kept are the addresses that identify nobody, and say something as they are.
var kept = map[string]bool{"127.0.0.1": true, "::1": true, "0.0.0.0": true, "::": true, "localhost": true}

const (
	macPattern    = `(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}`
	ipv4Pattern   = `(?:\d{1,3}\.){3}\d{1,3}`
	emailPattern  = `[\w.%+-]+@[\w.-]+\.[a-zA-Z]{2,}`
	ipv6Pattern   = `(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`
	domainPattern = `(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}`
)

var (
	// values is every kind at once, in one pass: a second would find the
	// stand-ins of the first and replace them again.
	values = regexp.MustCompile(strings.Join([]string{macPattern, ipv4Pattern, emailPattern, ipv6Pattern, domainPattern}, "|"))
	isMAC  = regexp.MustCompile("^" + macPattern + "$")
	isIPv4 = regexp.MustCompile("^" + ipv4Pattern + "$")
	// isDomain is what an e-mail address may have after its "@".
	isDomain = regexp.MustCompile(`^[\w.-]+\.[a-zA-Z]{2,}$`)

	quotedUser = regexp.MustCompile(`(?i)\b(user|username|account|login|for user|as user)\s+['"]([^'"]{1,64})['"]`)
	bareUser   = regexp.MustCompile(`(?i)\b(?:for user|user|logged in as|authenticated as)\s+([A-Za-z_][\w.@-]{1,63})\b`)
	sshUser    = regexp.MustCompile(`(?i)\b((?:Failed|Accepted|Invalid)\s+(?:password|publickey|user)\s+for\s+)(?:invalid user\s+)?([A-Za-z_][\w.@-]{1,63})\b`)
	hexDigit   = regexp.MustCompile(`[0-9a-fA-F]`)
)

func looksIPv6(s string) bool {
	if kept[s] {
		return false
	}
	// "12:30:45" is a time, not an address.
	return strings.Contains(s, "::") || strings.Count(s, ":") == 7
}

func (m *Mapping) fromIPv4(ip string) string {
	if kept[ip] {
		return ip
	}
	for _, part := range strings.Split(ip, ".") {
		if n, err := strconv.Atoi(part); err != nil || n > 255 {
			return ip // A version number, not an address.
		}
	}
	return assign(m.ipv4, ip, fakeIPv4)
}

// IP is an address's stand-in.
func (m *Mapping) IP(ip string) string {
	switch {
	case ip == "" || kept[ip]:
		return ip
	case isIPv4.MatchString(ip):
		return m.fromIPv4(ip)
	case strings.Contains(ip, ":"):
		return assign(m.ipv6, ip, fakeIPv6)
	}
	return assign(m.host, ip, fakeHost)
}

// MAC is a MAC address's stand-in, the one it has in a message's text.
func (m *Mapping) MAC(mac string) string {
	if mac == "" {
		return mac
	}
	return assign(m.mac, strings.ToLower(mac), fakeMAC)
}

// Host is a hostname's stand-in; a device that names itself by its address
// keeps the address's.
func (m *Mapping) Host(host string) string {
	switch {
	case host == "" || kept[host]:
		return host
	case isIPv4.MatchString(host):
		return m.fromIPv4(host)
	case strings.Contains(host, ":") && hexDigit.MatchString(host):
		return assign(m.ipv6, host, fakeIPv6)
	}
	return assign(m.host, host, fakeHost)
}

// Text is free text with what identifies someone in it replaced.
func (m *Mapping) Text(text string) string {
	if text == "" {
		return text
	}
	out := values.ReplaceAllStringFunc(text, func(v string) string {
		switch {
		case isMAC.MatchString(v):
			return assign(m.mac, strings.ToLower(v), fakeMAC)
		case isIPv4.MatchString(v):
			return m.fromIPv4(v)
		case strings.Contains(v, "@"):
			return assign(m.email, strings.ToLower(v), fakeEmail)
		case strings.Contains(v, ":"):
			if looksIPv6(v) {
				return assign(m.ipv6, v, fakeIPv6)
			}
			return v
		case kept[v] || strings.HasSuffix(v, ".invalid"):
			return v
		}
		return assign(m.domain, strings.ToLower(v), fakeDomain)
	})
	out = replaceGroups(sshUser, out, func(g []string) string { return g[1] + assign(m.user, g[2], fakeUser) })
	out = replaceGroups(quotedUser, out, func(g []string) string { return g[1] + " '" + assign(m.user, g[2], fakeUser) + "'" })
	return replaceGroups(bareUser, out, func(g []string) string {
		return strings.Replace(g[0], g[1], assign(m.user, g[1], fakeUser), 1)
	})
}

// TextFrom is Text for a message of host, whose own name is replaced too: a raw
// message carries it in its header, and a name with no dot in it looks like any
// other word. A device named by its address has nothing more to replace.
func (m *Mapping) TextFrom(host, text string) string {
	if host == "" || kept[host] || strings.Contains(host, ":") || isIPv4.MatchString(host) || !strings.ContainsFunc(host, isWord) {
		return m.Text(text)
	}
	lower, name := asciiLower(text), asciiLower(host)
	mailed := isDomain.MatchString(host) // An address is replaced whole, its user included.
	var b strings.Builder
	last := 0
	for from := 0; ; {
		i := strings.Index(lower[from:], name)
		if i < 0 {
			break
		}
		i += from
		end := i + len(name)
		from = end
		// Not a piece of a longer name: that one has its own stand-in.
		before, _ := utf8.DecodeLastRuneInString(text[:i])
		after, size := utf8.DecodeRuneInString(text[end:])
		dotted := after == '.' && strings.IndexFunc(text[end+size:], isWord) == 0
		if i > 0 && (isWord(before) || before == '-' || before == '.' || before == '@' && mailed) || end < len(text) && (isWord(after) || after == '-' || dotted) {
			continue
		}
		b.WriteString(text[last:i])
		b.WriteString(m.Host(host))
		last = end
	}
	b.WriteString(text[last:])
	return m.Text(b.String())
}

func isWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// asciiLower keeps every byte in its place, which strings.ToLower does not.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// replaceGroups is ReplaceAllStringFunc with the groups of each match, found
// in place: matched again on its own, "\b" would hold at its edges.
func replaceGroups(re *regexp.Regexp, s string, repl func(groups []string) string) string {
	var b strings.Builder
	last := 0
	for _, at := range re.FindAllStringSubmatchIndex(s, -1) {
		groups := make([]string, len(at)/2)
		for i := range groups {
			if at[2*i] >= 0 {
				groups[i] = s[at[2*i]:at[2*i+1]]
			}
		}
		b.WriteString(s[last:at[0]])
		b.WriteString(repl(groups))
		last = at[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// Real puts back what the stand-ins in s stand for: an agent asked about
// "host-02" searches for the host it was shown under that name. A name that
// was never given is left as it is.
func (m *Mapping) Real(s string) string {
	back := m.back()
	return standIn.ReplaceAllStringFunc(s, func(w string) string {
		if real, ok := back[strings.ToLower(w)]; ok {
			return real
		}
		return w
	})
}

func (m *Mapping) back() map[string]string {
	back := map[string]string{}
	for _, given := range []map[string]string{m.host, m.ipv4, m.ipv6, m.user, m.domain, m.mac, m.email} {
		for real, fake := range given {
			back[fake] = real
		}
	}
	return back
}

// RealPattern is Real for a regular expression, where an address may have its
// dots escaped, and where the real name must not be read as an expression.
func (m *Mapping) RealPattern(s string) string {
	back := m.back()
	return standInPattern.ReplaceAllStringFunc(s, func(w string) string {
		if real, ok := back[strings.ToLower(strings.ReplaceAll(w, `\.`, "."))]; ok {
			return regexp.QuoteMeta(real)
		}
		return w
	})
}

// standInPattern also takes the escapes of one letter, to pass over them: the
// "b" of \b is not the start of the name after it.
var standInPattern = regexp.MustCompile(`\\[A-Za-z]|[0-9A-Za-z](?:[0-9A-Za-z_.:@\-]|\\\.)*[0-9A-Za-z]`)

// Known is s with the hosts and users that already have a stand-in replaced,
// wherever they are written: on its own, "core-sw" looks like any other word.
func (m *Mapping) Known(s string) string {
	return standIn.ReplaceAllStringFunc(s, func(w string) string {
		if fake, ok := m.host[w]; ok {
			return fake
		}
		if fake, ok := m.user[w]; ok {
			return fake
		}
		return w
	})
}

// standIn finds a whole name: "host-1" is not the start of "host-12", nor
// 192.0.2.1 of 192.0.2.10.
var standIn = regexp.MustCompile(`[0-9A-Za-z][0-9A-Za-z_.:@\-]*[0-9A-Za-z]`)
