package mcpserver

import (
	"os"
	"testing"

	"SyslogStudio/internal/testenv"
)

func TestMain(m *testing.M) { os.Exit(testenv.Run(m)) }
