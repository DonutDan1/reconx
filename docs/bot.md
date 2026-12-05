# Discord bot: one target in, a report per phase

## Discord bot: one target in, a report per phase

`reconx bot` turns a Discord channel into a recon console. No library, no extra
dependency — it speaks the gateway and REST protocols directly.

```bash
# 1. create the app at discord.com/developers/applications, add a Bot, copy the token
# 2. invite it with scopes bot + applications.commands
install -d -m 700 ~/.config/reconx
cat > ~/.config/reconx/bot.json <<'JSON'
{
  "token": "YOUR-BOT-TOKEN",
  "channel_id": "123456789012345678",
  "guild_id": "987654321098765432",
  "allow_users": ["111111111111111111"],
  "allow_roles": [],
  "allow_active": false
}
JSON
chmod 600 ~/.config/reconx/bot.json

reconx bot --check                           # token · channel · posting · commands
reconx bot --probe 30                        # attach to the gateway, report what arrives
reconx bot                                   # connect and register /hunt
reconx bot --install-unit                    # systemd unit, enabled and started (root)
reconx bot --dry-run example.com --phases 1  # print the embeds, post nothing
```

| Command | What it does |
|---|---|
| `/hunt target:[domain]` | Creates (or reuses) the project and runs every phase in order |
| `/status` | What is running now, plus the last run's per-phase numbers |
| `/stop` | Stops the run in flight — the current tool is terminated |
| `/phases` | The phase map with each phase's last status |
| `/artifacts name:alive.txt` | Head and size of one artifact |
| `/scope add:*.acme.io` | Extend the current project's scope |

Accepts `example.com`, `*.example.com`, `https://host/path` or `10.0.0.0/24`.

**After every phase** the bot posts an embed with the phase's result count, elapsed time,
artifacts and their line counts, the state of every tool (`✔ ok · ✖ failed · ⏱ timeout`),
the problems it hit and anything the phase did not attempt. The run ends with a summary.

**If a command answers "The application did not respond"**, the bot is not seeing the
interaction. Run `reconx bot --check`: it says which hop is broken — a 401 token, a channel
the bot cannot see, missing **Embed Links**, no registered commands, or an empty allow-list
(which refuses every command by design). `journalctl -u reconx-bot` then shows one line per
command (`/status from donut (guild …)`), so "did it even arrive?" is answerable. If the
bot is not running under systemd, `reconx bot --debug` prints every gateway dispatch and
`reconx bot --probe 30` listens for interactions without starting a run.

**Safety.** The bot is a client of reconx, not a way around it:

- Starting runs needs an allow-listed user or role (or `allow_all: true` on a private
  server); the token lives in a 0600 file and is never echoed.
- Scope is enforced by reconx, so a target the project does not cover is dropped exactly as
  it would be from the CLI.
- Active phases (brute force, port scan, DAST) need `allow_active: true` **and** the
  `active` option on `/hunt` — the bot never sends payloads unasked.
- The bot holds one run at a time; a second `/hunt` is refused rather than queued.
