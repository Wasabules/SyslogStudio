package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"SyslogStudio/internal/localctl"
)

// CallTimeout bounds a question. The programs that start MCP servers give up
// on one after about a minute, without a word about why; stopping before that
// says what to do.
const CallTimeout = 45 * time.Second

const (
	// connectTimeout bounds finding who answers.
	connectTimeout = 2 * time.Second
	// longest is what a question or an answer may take on the channel.
	longest = 4 << 20
)

// Listen has a answer the questions about its directory until stop is called.
// A channel that cannot be opened is said in the log and costs the agents
// their answers, nothing else: messages are received without it.
func (a *Answerer) Listen() (stop func()) {
	l, err := localctl.Listen(a.Dir)
	if err != nil {
		if !errors.Is(err, localctl.ErrUnsupported) {
			slog.Warn("AI agents will not reach this SyslogStudio", "error", err)
		}
		return func() {}
	}
	go a.serve(l)
	return func() { l.Close() }
}

func (a *Answerer) serve(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Warn("AI agents may not reach this SyslogStudio", "error", err)
			// Out of descriptors, it would fail again at once.
			time.Sleep(time.Second)
			continue
		}
		go func() {
			defer conn.Close()
			a.serveOne(conn)
		}()
	}
}

// serveOne answers the one question a connection carries.
func (a *Answerer) serveOne(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(CallTimeout + 5*time.Second))
	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, longest)).Decode(&req); err != nil {
		return // Whoever only looked whether somebody answers.
	}
	ctx, cancel := context.WithTimeout(context.Background(), CallTimeout)
	defer cancel()
	_ = json.NewEncoder(conn).Encode(a.Answer(ctx, req))
}

// Ask asks the SyslogStudio running on dir. localctl.ErrNone is that none is.
func Ask(ctx context.Context, dir string, req Request) (Answer, error) {
	conn, err := localctl.Dial(dir, connectTimeout)
	if err != nil {
		return Answer{}, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	req.Protocol = Protocol
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Answer{}, fmt.Errorf("SyslogStudio did not take the question: %w", err)
	}
	var out Answer
	if err := json.NewDecoder(io.LimitReader(conn, longest)).Decode(&out); err != nil {
		if ctx.Err() != nil {
			return Answer{}, errTooLong
		}
		return Answer{}, fmt.Errorf("SyslogStudio closed without answering: %w", err)
	}
	return out, nil
}
