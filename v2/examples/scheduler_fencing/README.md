# Durable scheduler and fencing

Run from the `v2` module:

```sh
go run ./examples/scheduler_fencing
```

The example persists one-shot and cron jobs through the KV service, fires a
due operation under a leader lease, refuses a competing live leader, and
rejects the old leader's token after lease expiry and takeover. It then
loads the saved jobs into a fresh scheduler service to show persistence
across process-local service restarts. A fixed clock keeps the demonstration
deterministic; a production scheduler plugin runs the same lease and tick
path on its configured interval.
