# deploy: the backup of every night is a service

A crontab or a timer needs somebody to set it up, so most installations had no backup. setup.sh now turns on the profile `backup`,
unless this host has a timer or a crontab for it already.

- **It runs backup.sh itself.** inside.sh takes the place of the functions that need Docker. So there's one format, and restore.sh
  doesn't know the difference.
- **It has no access to Docker.** Whoever has Docker's socket is root on the host, and this container has every secret already.
- **It has no way out.** It's on the network `data` alone, which is internal.
- **It isn't root.** The settings and secrets are for whoever has installed Panoptes alone, so it runs as that user. The keys of the
  message bus are for the user of nats-auth alone. The service `backup-keys` runs as that one, and hands them over through a pipe in
  memory.
- **Postgres's image makes the dump,** because pg_dump mustn't be older than the server. Panoptes' own program encrypts. `backup-program`
  copies it into a volume, so there's no further image to publish.
- **It goes by the names of the files,** and not by what it remembers: a backup is due if there's none since the last 02:30. So it makes
  up for a night when the host was off, and a restart doesn't make a second one.

The first backup makes the key, and its log doesn't show it. `backup.sh --show-key` does.
