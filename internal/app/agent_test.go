package app

import (
	"encoding/json"
	"testing"
)

func TestTheCommandIsQuotedForItsShell(t *testing.T) {
	for _, c := range []struct{ word, goos, want string }{
		{"/opt/SyslogStudio", "linux", "/opt/SyslogStudio"},
		{"/home/me/My Apps/SyslogStudio", "linux", "'/home/me/My Apps/SyslogStudio'"},
		{"/home/o'neil/x", "darwin", `'/home/o'\''neil/x'`},
		{`C:\Tools\SyslogStudio.exe`, "windows", `C:\Tools\SyslogStudio.exe`},
		{`C:\Program Files\SyslogStudio.exe`, "windows", `"C:\Program Files\SyslogStudio.exe"`},
		{`C:\Tools (x86)\S.exe`, "windows", `"C:\Tools (x86)\S.exe"`},
	} {
		if got := shellWord(c.word, c.goos); got != c.want {
			t.Errorf("%s on %s: %s, want %s", c.word, c.goos, got, c.want)
		}
	}
	command, config := agentConnect([]string{`C:\Program Files\SyslogStudio.exe`, "mcp"}, "windows")
	if want := `claude mcp add --scope user syslogstudio -- "C:\Program Files\SyslogStudio.exe" mcp`; command != want {
		t.Errorf("the command: %s", command)
	}
	var read struct {
		MCPServers map[string]struct {
			Command string
			Args    []string
		}
	}
	if err := json.Unmarshal([]byte(config), &read); err != nil || read.MCPServers["syslogstudio"].Command != `C:\Program Files\SyslogStudio.exe` {
		t.Errorf("the configuration: %s, %v", config, err)
	}
}
