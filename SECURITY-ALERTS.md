# Python NetWatch: critical state changes and monthly retention

This branch preserves the original shell service in main and reconciles the
installed Python monitor (including history and sharded log protection). On
existing Python installations, do not use the legacy shell installer.

Normal state changes remain in the journal. New non-loopback TCP listeners,
known remote UDP port bindings, possible incoming TCP connections, new remote
login sessions, newly active remote services and firewall audit deviations
raise critical notifications with the desktop's existing Yaru warning sound (fallback freedesktop), two pulses. A
socket observation does not prove external reachability or an intrusion.
Untrusted/stale firewall state is reported as uncertainty, not a confirmed
configuration change. Distinct states use separate rate-limit keys.

Defaults: sound on, volume 70%, repeat window 60 seconds. --no-notify disables
banners and sounds; --no-sound mutes sound only. --alert-volume accepts 1..100,
--alert-repeat accepts 1..600 seconds, --sound-repeats 1..3, --sound-categories accepts event kind IDs
separated by commas (empty = all critical). Root is never used for playback.

A successful, recent ProcessWatch announcement for the exact remote systemd
unit can be followed by a journal-only state confirmation. Only an owner-root,
non-writable-by-others marker under the preconfigured agent log location is
accepted, with bounded size and 90-second age. Missing or untrusted marker
never suppresses confirmation. Startup baseline, newly listening socket,
or new login session are independent observations. This deliberately does not
infer a command from a port number or suppress unrelated connection evidence.

Log write and service startup no longer prune. --cleanup alone removes
recognized owned shards older than 30 days, subject to timestamp constraints.
Existing files are retained during migration. The monthly systemd timer is the
only scheduled cleanup entry point. Shards roll over without deletion.

For an existing installed Python release, verify current unit/drop-in and
hash. Copy just the reviewed netwatch.py to a new versioned release directory;
keep the current log directory, interval, firewall audit, history and existing
service settings. Update the existing service and cleanup ExecStart overrides
to that identical new file, and retain OnCalendar=monthly. Validate the
effective commands with systemctl --user show, restart only the monitor and
timer, verify new events are appended, and verify history. Never invoke
--cleanup during deployment, never run the old shell installer or modify
remote-access settings. If initialization fails, restore the previous unit
overrides with the previous Python code; do not allow an older shell cleanup
to touch this log directory. Test with temporary log files and synthetic
fixtures only. The actual live monitor is not part of automated unit tests.

The renderer uses /usr/bin/paplay and the existing Yaru dialog-warning.oga (freedesktop fallback)
sound; no network or new audio file is needed. A confirmation that arrives before
the request notification may alert separately; uncertain matches fail open.

Local DNS, routes/rules, forwarding and GNOME proxy settings are also sampled
read-only. Baseline is quiet, confirmed changes alert; failed reads are recorded
as unavailable, not changes. Only digests are retained for these settings, never
proxy URLs or raw configuration values.
