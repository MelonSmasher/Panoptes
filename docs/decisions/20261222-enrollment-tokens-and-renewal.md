# How an eye joins, stays and gets its config

**Context.** Eyes, the api and whoever deploys Panoptes all depend on these formats, and eyes
in the field can't be changed all at once.

**Decision.**

- **A token** is `panoptes1_` and base64url of 64 bytes: a secret, and the SHA-256 of the
  certificate authority's public key (its DER form, as kubeadm does it). The server sends the
  authority's certificate along with its own, and the eye trusts it if the hash matches.
- **A token is for a site or for one eye.** For a site, it makes a new eye. Only one that was
  made for an existing eye replaces that eye's keys.
- **Asking twice is safe.** The same token with the same keys gets the same answer, so an eye
  stores its keys before it asks.
- **Every signature starts with a label**, because the same nkey signs NATS's nonces.
- **Renewal needs nothing but the key.** An eye asks for a new JWT after a third of the old
  one's life, whenever it has expired, and when NATS refuses it. `PERMISSION_DENIED` is the one
  answer that means the key was revoked.
- **The whole config is sealed**, not only the secrets in it, and in two layers. The inner one is
  NaCl's anonymous sealed box: its sender's key is made for that config and thrown away, so only
  the eye's key opens it. The outer one is a box between the api's curve key and the eye's, and
  proves who wrote it. It doesn't keep a secret from whoever has the api's key.
- **The organization, the eye, the version and the purpose are in the inner layer**, and the eye
  goes by those. A config that doesn't open or doesn't fit is ignored, and the last good one stays
  in force. Configs from before there were two layers are refused. A migration has removed them
  from the database, and the api writes others.
- **The process that eyes enroll with writes no configs.** Hosts talk to it before they've proven who
  they are. It marks the eye in the database, and the api writes the config within a second:
  Postgres notifies it, and it looks by itself every minute, and when it starts. Until then, a new
  eye waits, and one that enrolled again goes by the config that it had. It keeps its old curve
  key for that, and deletes it when the first config for the new one arrives.
- **That process has a login of its own for the database**, `panoptes_enrollment`. It can't read or
  write any table. It can call five functions, which do what enrolling and renewing take, and check
  everything themselves: `enroll_eye`, `enrolled_eye`, `enroll_worker`, `enrolled_worker` and
  `check_worker`. Nothing changes without the secret of a token that's good. The process with the
  NATS operator's key has a login too, which reads the revoked keys and nothing else.
- **An administrator's token is the consent to send credentials.** When the api writes the first
  config for a key, it checks that a token was used to enroll that very key, and that it was made
  for that eye, or for the new one that it became. A token is good for one key. It keeps the answer
  with the key. Without consent, the config has no credentials and says that they're withheld, the
  event `eye.unapproved` goes to the log and to whoever gets alerts about eyes, and the eye's page
  says so.
- **The eye's site is in its config and in every renewal**, since it's part of the subjects
  that it publishes on. When its permissions change, the eye reconnects by itself.
- **A worker** enrolls the same way, through RPCs of its own. An admin creates it first and says
  which address spaces it's for, so its token is always for one worker. It has no curve key and no
  config: its jobs say everything. Its JWT lives an hour instead of a day, because that's how
  long it could still get jobs of an address space that was taken away from it.
- **A worker asks every 20 seconds what it must leave alone**, with the call `CheckWorker`. The
  answer has the exclusions of its address spaces, and the addresses of devices that scanning is
  switched off for, all as of one moment. A worker that hasn't had one for 75 seconds connects to
  nothing. So an exclusion counts within two minutes, for jobs that
  wait or run as well, and whether or not the endpoint can be reached.

**What someone gets who takes over the process that eyes enroll with.** It's the one that
strangers can talk to, so this is worth knowing.

- **While an eye or a worker enrolls with a good token, they can enroll keys of their own instead.**
  They're then that eye, with everything that it's told, the credentials of its switches included.
  That's accepted. It takes a token that an administrator has just made, for that one eye, and it
  works once. The host that was meant to enroll is refused, because its token has been used. With a
  token for a new eye, they get whatever that eye is given later.
- **On the message bus, they can pretend to be any eye or worker, and nobody else.** The process signs
  the JWTs of those, but the NATS server holds every such JWT to a template. So they can publish false
  observations, heartbeats and results, hear and answer commands to eyes, and take jobs and sealed
  configs before the real ones get them. They can't open a config, and no eye takes one from them. The
  api sends the real one again when the eye's heartbeat shows that it's missing. They can't touch a
  stream, publish an event, a job or a config, or read observations and results. Making new keys for
  eyes and workers shuts them out, and the real ones come back by themselves.
- They can answer eyes and workers that renew their JWTs, or not, and give a host that enrolls
  another key to check its configs with.
- They can see and replace the screenshots that workers are uploading right then, in the inbox. The
  role `results` takes each file from there within moments, and makes sure that it's a JPEG. This
  process has no way to the ones that are kept. A replaced one shows a wrong picture of one device.
- They can use up the database server's CPU, memory and disk, with 16 connections at most. No
  transaction of theirs lasts longer than about 20 seconds, because the api ends those that do. So
  with a good token, they can hold up a change of settings for that long, again and again. Without
  one, there's no lock they can take that anybody waits for.
- **They can't** open or write a config, read a secret, encrypted or not, read or change the
  inventory and the settings, make tokens, have another eye poll a switch, or put keys in the place
  of an eye's without a token for it.

**What it rules out.**

- Changing the api's curve key, or the authority's key, without enrolling every eye again.
- Enrolling through a proxy that ends TLS.
