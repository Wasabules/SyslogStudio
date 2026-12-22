# SyslogStudio for AI agents

An agent — Claude Code, Claude Desktop, Codex — asks SyslogStudio about what it receives, over the Model Context
Protocol. The same as SnmpLens's (its `design/mcp.md`), with one difference that matters: SnmpLens's server opens its
own files, and SyslogStudio's cannot. The database belongs to one process, is encrypted under a password only the
window was given, or is the system service's.

## How a question travels

```
agent's program --stdio--> SyslogStudio mcp --local channel--> the window, or --headless --> engine
                                        \--(neither runs)----> the system service's control channel
```

- **`SyslogStudio mcp`** (`internal/mcpserver`) is started by the agent's program. It opens no port and no database, sees
  no key, and decides nothing.
- **The local channel** (`internal/localctl`) is a Unix socket in the data directory (0600, and the peer's uid is
  checked), or a named pipe whose owner is checked. One question and one answer per connection. It carries
  `internal/agent`'s questions alone, not the service's protocol, whose methods change things and hand over keys.
- **The access is read where the answer is made**, at every question (`agent.json`). A file that is absent or damaged
  allows nothing.
- **With no window**, the service answers through its own channel, to the accounts an administrator allowed. The check
  and the record are then made by `SyslogStudio mcp`. A sealed service keeps nothing readable: the agent is told that the
  window has to be open.

## Decisions

- **Off until switched on, and read-only.** `agent.Source` has no method that changes anything.
- **What leaves the machine is said** beside the box, and can be masked: the stand-ins of the anonymous mode
  (`internal/anonymize`), which the agent can use in its questions. They live as long as the process that answers.
- **No secret in an answer.** A webhook's address is often its password: destinations have a name and a kind, and the
  addresses quoted in delivery errors are taken out.
- **Every call is recorded**, without its answer, and one that cannot be is not answered (`agent-log.jsonl`, 2 MB, one
  older file kept).
- **Messages are untrusted.** Anybody who can send a packet writes them. They are values of named fields, on one line,
  without control or direction characters, cut, and the agent is told what they are. That lowers the risk; it does not
  remove it for an agent that can also act elsewhere.
- **An answer has a size.** Agents' programs cut one past about 25,000 tokens without a word: 100 messages a page,
  500 characters a message, less of the raw text as the page grows.
- **A question is not misread in silence.** A time, a severity or an expression that cannot be read is an error. Counting
  by group with a regular expression is refused: the history would count what the expression leaves out.
- **Two questions at a time**, 45 seconds each: a search with no period reads the whole history while messages arrive.
- **Not chosen device by device**, unlike SnmpLens: every device is readable once the access is given. The history's
  filter takes one address, not a list.
- **The section is the native window's alone.** Called from a page, it would let the page give itself the access.

## The assistant

A panel at the right of the page, in the native window, where the person asks. It runs **their own Claude Code**, signed
in as they signed it in, with `SyslogStudio mcp` as its only tools (`internal/assistant`).

- **None of its own tools.** What a message says reaches the agent, so one with a shell or the person's files could be
  talked into using them. It is started with `--tools ""`, `--strict-mcp-config` and `--setting-sources ""`, and says at
  each question which tools it has: a session that has any other is ended before a word of its answer is shown.
- **It follows the access** of Settings > AI agent, being the same server. Off, it asks nothing.
- **With stand-ins, both ways.** The person knows the devices by their real names: those are replaced in what they send,
  as far as they can be told from other words, and put back in what they read.
- **A message is attached, not sent.** "Ask the assistant" on the messages selected begins a question, which leaves with
  them once the person sends it. Each message is one line of a block it cannot close.
- **Nothing is fetched**: a link in an answer is its text, an image nothing.
- **Nothing is kept**: the conversation is the window's, and Claude Code is told not to write it.
- **Claude Code alone**, until another agent was seen to keep to the tools it is given.

### On Anthropic's terms

Read on 2026-12-22 at code.claude.com/docs/en/legal-and-compliance. Running Claude Code from a product asks for the
Commercial Terms to be agreed to, for the program to be unmodified, for no way of signing in to be removed, and for each
person to use their own credentials. The same page forbids a developer to offer a claude.ai login in their application, or
to route requests through people's subscriptions on their behalf; it says that this does not prevent a person from signing
in to the unmodified program with their own.

The assistant starts the program the person installed, unmodified, and never sees a credential. Whether that is enough is
for the publisher of SyslogStudio to settle, the Commercial Terms included, **before a release carries the panel**. The
product may say in plain text that it runs Claude Code, and may not use its name or logo as part of its own.

Also to watch: the documentation announces that `-p` will start in "bare" mode by default, which does not read a
claude.ai login. The panel would then say that nobody is signed in.

## Order

- [x] **1.** The questions, the channel, `SyslogStudio mcp`, Settings > AI agent, connecting the installed agents.
- [x] **2.** The assistant.
- [ ] **3.** Proposals: an alert rule, a source rule, a saved filter, a route, drafted by the assistant and applied by the
  person.
