# Configuration

rtpflux reads one TOML file, by default `/etc/rtpflux/rtpflux.toml`. Pass
another path with `-c`:

```sh
rtpflux -c /path/to/rtpflux.toml           # run
rtpflux --check -c /path/to/rtpflux.toml   # validate and exit
rtpflux --print-example-config             # print the commented example
```

The commented example is also in the repository as
[`config/rtpflux.toml`](https://github.com/RustedBytes/rtpflux/blob/main/config/rtpflux.toml).

## Rules

- Every section is optional except `[[interface]]`. A missing key takes
  its default value (shown below).
- Unknown keys are an error. That catches typos such as `adress`.
- `--check` reports every problem at once, not just the first:

```text
rtpflux: bad.toml: invalid configuration:
  - interface 'a': address must be a concrete address
  - ports.min: must be even and non-zero (RTP on even, RTCP on odd ports)
  - ports: 5 RTP/RTCP pairs cannot serve sessions.max = 100 (two pairs per call)
```

- Besides the per-key ranges below, the check rejects listeners that
  clash (two sockets of one transport on the same port, with the same
  address or a wildcard), a `control.listen` port inside the media port
  range of an interface on the same address, `xdp.devices` entries that
  are not device names, and interface names with whitespace.
- Settings that are valid but probably not what was meant are
  **warnings**: they never stop the relay. `--check` prints them on
  stderr and still reports the file as valid; at start-up they are
  logged at `warn`. They cover `ng` listeners reachable beyond loopback
  and private networks, a web UI not on loopback, Redis without a
  password or on another host, settings that have no effect (for
  example `xdp.devices` with `enabled = false`, `bitrate` for a lossless
  format, `[recording.s3]` with local storage), more `workers` than the
  port range can use, ports below 1024, and relative paths.

```text
rtpflux: rtpflux.toml: warning: webui.listen: 0.0.0.0:8090 is not loopback; the login travels without TLS unless a reverse proxy adds it
rtpflux.toml: configuration is valid
```

## `[control]`: the SIP proxy's connection

```toml
[control]
listen = ["127.0.0.1:2223"]   # default
listen_tcp = []               # ng over TCP (none by default)
listen_http = []              # ng over HTTP and WebSocket (none by default)
max_message = 65535           # largest command, in bytes (512 to 65535)
# native_socket = "/run/rtpflux/native.sock"   # the native API (off by default)
native_uids = []              # user ids allowed on native_socket, besides the relay's and root
native_max_endpoints = 0      # endpoints per tenant on the native API (0: up to sessions.max)
# pcm_dir = "/run/rtpflux/pcm"  # where external audio services listen (PCM streams)
native_listen = []            # the native API over TCP too (needs native_tokens)
native_tokens = {}            # tenant = "token" (16 characters or more), for native_listen
native_event_journal = 65536  # native API events kept for replay from a cursor
```

`listen` takes one or more `address:port` pairs. The ng protocol has no
authentication, so listen only on loopback or a private network that only
your SIP proxies can reach. `listen_tcp` and `listen_http` serve the same
commands over TCP, and over HTTP (`POST /ng`, `/ng-plain`) and WebSocket
(`ng.rtpengine.com`); see
[Over TCP, HTTP and WebSocket](control-protocol.md#over-tcp-http-and-websocket).

`native_socket` serves the [native control API](native-api.md), for a
B2BUA or softswitch that manages media endpoints itself. It is a Unix
socket: only the relay's own user, root and the user ids in `native_uids`
may connect (checked with the peer's credentials). The file is mode 0600,
0666 when `native_uids` lists other users, or 0660 with
`native_socket_group`.

`native_listen` serves the same API over TCP, for a softswitch on another
host. Each connection authenticates with one of `native_tokens` first, or
with one of `native_tokens_file` (re-read when it changes, for rotation),
and is then that tenant's. There is no TLS. A non-loopback `native_listen`
is refused unless `native_allow_remote = true`: listen on loopback behind
an authenticated TLS proxy.

`native_rate_limit` caps the requests per second of each tenant.
`ng_protect_native` keeps `ng` from changing calls that hold native
endpoints. See [Connecting](native-api.md#connecting). `pcm_dir` is the directory where external audio services listen
for [PCM streams](native-api.md#pcm-streams); a stream names its socket by
its file name there.

## `[[interface]]`: where media flows

Each `[[interface]]` block is a named local address. You need at least
one.

```toml
[[interface]]
name = "external"
address = "203.0.113.10"
```

| Key | Meaning |
|---|---|
| `name` | Name used by the proxy to pick the interface (`direction`). Must be unique. |
| `address` | Local IPv4 or IPv6 address the media sockets bind to. Must be a real address, not `0.0.0.0`. |
| `advertise` | Address written into the SDP. Defaults to `address`. |

**Example: behind a 1:1 NAT.** Many cloud servers have a private address
on the network card and a public address mapped onto it. Bind to the
private one and advertise the public one:

```toml
[[interface]]
name = "public"
address = "10.0.0.5"          # on the network card
advertise = "198.51.100.20"   # what phones must send to
```

**Example: bridging two networks.** A relay with one leg on the internet
and one on an internal network:

```toml
[[interface]]
name = "external"
address = "203.0.113.10"

[[interface]]
name = "internal"
address = "10.0.0.5"
```

The proxy then chooses per call with the `direction` option, for example
`direction=external direction=internal` in Kamailio. The first name is
the offerer's side and the second the answerer's. Without `direction`,
both sides use the first interface. See
[Control protocol](control-protocol.md#offer).

## `[ports]`: the media port range

```toml
[ports]
min = 30000   # default; must be even
max = 60000   # default
```

RTP uses even ports and RTCP the next odd port. Each call needs two
pairs, one for each side, so the range must hold at least
`2 × sessions.max` pairs. The defaults give 15,000 pairs, enough for the
default 5,000 sessions. Open this range in your firewall.

## `[sessions]`: limits and timeouts

```toml
[sessions]
max = 5000             # most calls at once
timeout = 60           # seconds without media before a call ends
silent_timeout = 3600  # the media timeout of calls on hold
final_timeout = 0      # the longest a call may last (0: no limit)
offer_timeout = 3600   # seconds an offer waits for its answer
strict_source = false  # every call as if flagged strict-source
require_fd_limit = false  # refuse to start when the open-file limit cannot cover max
# state_file = "/var/lib/rtpflux/state.json"
# redis = "redis://:password@127.0.0.1:6379/0"
# redis_key = "rtpflux:state"
# ledger = "/var/lib/rtpflux/ledger.jsonl"   # the native API's durable operation ledger
ledger_retention = 86400                     # seconds an operation's outcome is kept
ledger_quota = 100000                        # operation keys kept per tenant
```

- `timeout` ends an answered call whose media stopped in both directions.
  That protects against proxies that never send `delete`, for example
  after a crash. It counts from the answer, so a call that rang for a
  long time is not ended the moment it is answered.
  A media section of a call ends alone when only its media stopped; the
  dialog ends with its last section.
- `offer_timeout` ends an offer that is never answered, this long after
  the offer, whether or not early media flows. While a call rings, the
  media timeout does not apply. The default (an hour) is rtpengine's.
- When a call ends on its own like this, its dialog is removed too:
  later commands for it get "unknown call", and its ports can serve new
  calls.
- `silent_timeout` replaces `timeout` for a call on hold: a media section
  that either party offered or answered `sendonly`, `recvonly` or
  `inactive`, or with the address `0.0.0.0`. A held call without music on
  hold sends nothing, so it would otherwise end after `timeout`. When the
  call is resumed (`sendrecv` again), `timeout` applies again. It must
  not be shorter than `timeout`.
- Native API endpoints and parties made by `create` follow the same
  rules: an endpoint whose side sends nothing for `timeout` ends
  (`endpoint.timeout`, then `endpoint.destroyed` with reason `timeout`),
  bridged or not, a video room's too. It is held only when its own SDP
  says so. Media sent to an endpoint counts as well, so a listener
  bridged to a talker stays.
- `final_timeout` ends a call this many seconds after its first offer,
  whatever its media (0, the default: no limit).
- `strict_source = true` treats every call as if the proxy sent the
  `strict-source` flag: once the relay has learned a side's address from
  its media, media from any other source is dropped, so a third party
  cannot inject audio into a call. The cost: a phone whose NAT mapping changes mid-call is not
  followed. See [NAT and latching](media.md#nat-and-latching).
- `require_fd_limit = true` stops the relay at start when its open-file
  limit, raised to the hard limit, is below four sockets per session of
  `max` plus the descriptors it keeps for everything else (a sixteenth
  of the limit, 256 to 4,096). By default it only warns, and media past
  the limit is refused with `exhausted` while calls are live.
- `max` is the most calls (dialogs) at once: an offer for a new call
  beyond it is refused with `session limit reached`; re-offers of
  existing calls always pass.
- `state_file` keeps calls across restarts. See
  [Operations](operations.md#restarts).
- `redis` keeps the same state in Redis, as well as or instead of the
  file: `redis://[[user]:password@]host[:port][/db]` (port 6379 and
  database 0 by default; `rediss://` with TLS is not supported).
  `redis_key` is the key (default `rtpflux:state`); give each relay its
  own. See [Operations](operations.md#state-in-redis).
- `ledger` makes the native API's operation keys durable. It needs
  `state_file`. A keyed mutation's state and its outcome reach the disk,
  in one journal record, before it is acknowledged. A retry after a crash
  gets the first outcome or runs it, never twice. A relay that cannot
  open its ledger does not start. See
  [Operation keys and the ledger](native-api.md#operation-keys-and-the-ledger).

### The state journal

With `state_file`, changes are appended to a journal beside it
(`<state>.journal.<generation>`) instead of rewriting the whole file:
- **Records.** Each one holds what changed: the sessions, endpoints,
  recordings, parties' labels, connections and owned resources touched,
  new tombstones, the other (small) state when it changed, and a keyed
  operation's outcome. It is not the whole state, so its cost does not
  grow with the number of calls.
- **Syncs.** They run on a thread of their own, many records at once
  (group commit). A durable reply waits for its record; nothing else
  waits for the disk.
- **Compaction.** When the journal holds more than 4 MiB, and four times
  the last snapshot, the whole state is written as a new snapshot (the
  state file), and a new journal file begins. The old one is removed once
  the snapshot is on the disk. At a start and at a stop the state is
  written whole too.
- **Restart.** The snapshot, then the journal files of its generation and
  after, in order. A record cut short by a crash is skipped.

Measured (`tests/durable.rs`, 16 connections making and destroying
endpoints with keys, durable, on an i9-9900K):

| Live endpoints | Before the journal | With it |
|---|---|---|
| 10 | 63 operations/s, p50 222 ms | 2943 operations/s, p50 4.7 ms |
| 1000 | 17 operations/s, p50 783 ms | 1677 operations/s, p50 8.0 ms (p99 101 ms: compactions) |

The control thread's work per request does not grow with the calls a
relay holds either. A call's dialogs are found through an index by
`call-id`. Endpoints whose dialogs went away are found from the dialogs
removed, and expired leases from the next lease deadline, with one full
pass a second. Parties' labels and connections are pruned only when a
party can have gone. The active-call count is kept, not counted. Same
test on another machine (a cloud VM), with 500 bridged calls on top
(labelled parties and connections):

| Live endpoints | Before | Now |
|---|---|---|
| 1000 | ≈1800 operations/s, p50 8.2 ms | ≈5500 operations/s, p50 2.2 ms |
| 1000, and 500 bridged calls | ≈480 operations/s, p50 31 ms | ≈1300 operations/s, p50 12 ms |

Through a B2BUA (Ferroswitch, two endpoints and a bridge per call, 20
calls a second), the control thread's CPU per call set up went from about
2.2 + 0.0145 ms per live call to about 2.3 + 0.0058 ms: 25.4 → 11.0 ms
with 1600 live calls, 30.4 → 16.1 ms with 2400.

A slow disk no longer stops the control thread either. Before, a request
could time out (`the relay is busy`) behind a state file sync.

## `[ha]`: exclusive controller ownership

```toml
[ha]
enabled = false
state = "/var/lib/rtpflux/ownership.json"    # accepted claims, synced
authority_keys = { k1 = "…" }                # key id → HMAC-SHA256 secret
```

- **`enabled`**: fencing of the native API. Every mutation must prove
  three things for the groups of the resources it touches: the current
  ownership epoch, a running lease, and the owner's token. Grants come
  from an ownership authority that signs them with one of
  `authority_keys`. `ng` cannot change a call holding native endpoints;
  it can still read it.
- **`state`**: the highest epoch accepted per group, synced before a claim
  is acknowledged. A relay that cannot read it does not start.
- **`authority_keys`**: each at least 32 characters. Several keys allow
  rotation: a claim names its `key_id`.

See [Exclusive ownership](native-api.md#exclusive-ownership-ha).

## `[runtime]`: threads and buffers

Everything here is allocated once at start-up; nothing grows while calls
run.

```toml
[runtime]
workers = 0            # media threads; 0 = one per CPU
batch = 32             # packets per receive/send system call (1 to 64)
ring_capacity = 4096   # packet slots per worker (a power of two)
packet_buffer = 2048   # bytes per packet buffer (1500 to 65535)
receive = "io_uring"   # or "recvmmsg"
pcm_shards = 0         # threads serving every PCM stream; 0 = one per CPU, at most 4
```

The defaults suit most systems. A smaller `workers` value leaves CPUs for
other services on the same host.

`receive` chooses how the media workers read their sockets:

- `io_uring` (the default; Linux 6.0 or later): one multishot receive per socket keeps
  receiving into a ring of `ring_capacity` buffers per worker (each
  `packet_buffer` plus 144 octets), and the datagrams of every socket are
  read from one completion queue, with no system call per socket or
  packet. A worker whose kernel lacks it, or where it is not allowed,
  logs a warning and uses `recvmmsg`. Docker's default seccomp profile
  does not allow it: in a container, see
  [Getting started](getting-started.md#5b-or-run-it-in-a-container). It costs the buffers' memory (9 MB per worker with the
  defaults).
- `pcm_shards`: the threads that serve PCM streams (`stream.start`).
  Each serves many streams, and a stream stays on one, so there are no
  threads per stream. See [PCM streams](native-api.md#pcm-streams).
- `recvmmsg`: epoll says which sockets have datagrams, and each is read in
  batches of up to `batch`, one system call per socket per batch. With
  many calls, each socket has a packet or two at a time, so that is about
  one system call per packet.

On an Intel Xeon E5-1620 v3 (4 cores, 8 threads; Linux 7.0, loopback,
172-octet datagrams),
`cargo bench -p rtpflux-uring` measured the receiving thread's CPU time
per datagram:

| Load | `recvmmsg` | `io_uring` |
|---|---|---|
| 1 socket, flooded | 2.6 µs | 2.2 µs (1.2×) |
| 16 sockets, 100 000 packets/s | 3.1 µs | 2.2 µs (1.4×) |
| 256 sockets, 100 000 packets/s | 3.7 µs | 2.3 µs (1.6×) |
| 1024 sockets, 100 000 packets/s | 3.7 µs | 2.3 µs (1.6×) |
| 4096 sockets, 200 000 packets/s | 3.7 µs | 2.7 µs (1.4×) |

Measure on your own hardware: the gain depends on the
kernel, the NIC and how many calls each worker carries. Sending is
`sendmmsg` either way, and calls in the [XDP fast path](xdp.md) do not
reach the workers at all.

## `[xdp]`: the kernel fast path

```toml
[xdp]
enabled = false                         # default
devices = ["eth0"]                      # required when enabled
mode = "native"                         # or "generic"
object = "/usr/lib/rtpflux/rtpflux-xdp" # the compiled XDP program
af_xdp = false                          # AF_XDP receive path (af-xdp builds)
af_xdp_frames = 2048                    # AF_XDP memory per queue, 4 KiB frames
```

`af_xdp` receives the traffic the kernel does not relay (SRTP, WebRTC,
BUNDLE, calls not settled yet) through AF_XDP sockets on the first device
in `devices`, instead of the kernel's UDP stack. It needs `enabled = true`
and a build with the `af-xdp` cargo feature. `af_xdp_frames` (64 to
65,536) is the memory of each receive queue's socket, in 4 KiB frames:
the default 2,048 frames is 8 MiB per queue.

With XDP enabled, `sessions.max` can be at most 16,384, because the
kernel's flow table holds 65,536 entries and each call uses 4. See
[XDP fast path](xdp.md).

## `[log]`: logging

```toml
[log]
level = "info"    # error, warn, info, debug or trace
format = "full"   # or "compact"
```

The `-l`/`--log-level` option overrides `level`, and so does the
`RUST_LOG` environment variable. See [Operations](operations.md#logs).

## `[metrics]`: Prometheus metrics

```toml
[metrics]
listen = ["127.0.0.1:9101"]   # default: [] (off)
```

Serves `GET /metrics`. See [Operations](operations.md#metrics).

## `[webui]`: the web UI

```toml
[webui]
listen = "127.0.0.1:8090"   # default: none (off)
user = "admin"              # required with listen
password_hash = "pbkdf2-sha256:…"  # required with listen: rtpflux --webui-hash
realm = "rtpflux"           # the login prompt's realm
max_connections = 64        # concurrent HTTP connections (1 to 4096)
refresh_ms = 2000           # how often the pages refresh (500 to 60000)
log_buffer = 2000           # log lines kept for the Logs page (0: off)
```

A read-only website showing traffic, calls, statistics and logs. Keep it
on `127.0.0.1` or behind a TLS reverse proxy: the login is sent with
every request. See [Web UI](webui.md).

## `[recording]`: call recordings

```toml
[recording]
dir = "/var/spool/rtpflux"
format = "pcap"       # pcap, wav, flac, opus or mp3
channels = "stereo"   # or mono
sample_rate = 8000    # 8000, 16000, 24000 or 48000
bitrate = 32          # kbit/s, for opus and mp3
keep_pcap = false     # keep the pcap once converted
storage = "local"     # or "s3"
file_name = "{call_id}-{from_tag}-{section}"   # the default
max_mixer_recordings = 64   # conference mixers recorded at once
denoise = false       # suppress each party's noise when converting
denoise_engine = "rnnoise"  # or "dtln" (cargo feature `dtln`)

[recording.metadata]  # tags in every recording (optional)
company = "Example Ltd"

[recording.agc]       # level the parties when converting (optional)
enabled = false       # the default: audio as received
target_lufs = -18     # the loudness each party is brought to, -40 to -6
max_gain_db = 24      # the most a quiet party is raised, 0 to 40

[recording.s3]        # with storage = "s3"
bucket = "call-recordings"
region = "eu-west-1"
# endpoint = "https://minio.example.com"   # S3-compatible servers
prefix = "rtpflux/"
path_style = false
keep_local = false
workers = 4           # recordings uploaded at once, 1 to 64

[recording.s3.webhook]  # optional: notify after each upload
url = "https://hooks.example.com/recordings"
timeout_ms = 5000           # each attempt, DNS to response
connect_timeout_ms = 2000
attempts = 5
backoff_ms = 1000           # doubled per retry, jittered
backoff_max_ms = 30000
queue = 1000

[recording.s3.resolver]  # optional: ask where each recording goes
url = "https://hooks.example.com/recording-storage"
timeout_ms = 5000           # each attempt, DNS to the end of the answer
attempts = 5
backoff_ms = 1000           # doubled per retry, up to 30 s
on_failure = "default"      # or "keep": leave the files in `dir`
```

`dir` is where `start recording` writes. It is created at start; without
it, recording requests are refused. The other keys choose what a
recording becomes when it ends; `start recording` can override each of
them per call. `mp3` needs a build with the `mp3` feature.

`file_name` names the files (without the extension). It is text made of
letters, digits and `. - _ @`, and the placeholders `{call_id}`,
`{from_tag}`, `{to_tag}`, `{section}`, `{date}` (`2026-11-25`), `{time}`
(`142530`, both UTC, when the recording starts) and `{timestamp}` (Unix
seconds); for a conference mixer's recording (native API), `{mixer_id}`,
`{recording_id}` and `{track}` too (`-`, `-` and empty for a call's).
With the default `file_name`, a mixer recording is called
`mixer-{mixer_id}-{recording_id}-{section}{track}`. Values are made file-name safe as before. A name that a file
already has is never reused: the next recording of it gets `-2`, `-3`,
…, so even a template without the call-id never mixes two recordings
(`--check` warns about one without `{call_id}` and `{section}`). For
example, `"{date}_{time}-{call_id}-{section}"` sorts by time.

`max_mixer_recordings` limits the conference mixers recorded at once
through the native API (`recording.start` with a `mixer_id`; see
[Recording a mixer](native-api.md#recording-a-mixer)).

`[recording.metadata]` holds tags every recording carries, in its JSON
and embedded in its audio file; see
[Recording metadata](call-features.md#recording-metadata).

`storage = "s3"` uploads finished recordings to a bucket and removes the
local copies; it needs a build with the `s3` feature, and credentials in
the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`). See
[Storing recordings in S3](call-features.md#storing-recordings-in-s3).
`[recording.s3.webhook]` posts a notification after each upload; see
[Upload notifications](call-features.md#upload-notifications-webhook).
`[recording.s3.resolver]` chooses the bucket of each recording; see
[A storage per recording](call-features.md#a-storage-per-recording-resolver).

## `[ice]`: ICE towards endpoints that use it

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"full"` | `"full"`: the relay is a full ICE agent (it checks the endpoint's candidates, nominates or accepts a nomination, keeps checking consent); `"lite"`: it only answers checks. The `ICE-lite` option overrides it per call. See [ICE](media.md#ice). |
| `pacing_ms` | `50` | Ta: how often the relay's agents send a new check (5–1000 ms) |
| `stun_server` | none | A STUN server (`host:port`) the relay asks for its public address on each interface without `advertise`, at start and every 5 minutes; it is offered as a server-reflexive candidate |

```toml
[ice]
mode = "full"
pacing_ms = 50
# stun_server = "stun.example.net:3478"
```

The server-reflexive candidate uses the media port itself, so it is right
behind a NAT that keeps ports (a 1:1 NAT, or an endpoint-independent one
that preserves them). Elsewhere it does no harm: the endpoint's checks to
the host candidate still find their way, and the relay learns the address
they come from. With a known public address, set `advertise` on the
interface instead.

## `[audio]`: cleaning decoded audio

These apply to the legs whose audio the relay decodes: transcoded ones,
and those with [`denoise`](call-features.md#noise-suppression).

| Key | Default | Meaning |
|---|---|---|
| `conceal_loss` | `false` | Rebuild lost Opus packets before converting, from the in-band FEC of the packet that follows, else by extrapolation; a packet that arrives after its place was rebuilt is dropped. The relay's Opus offers then ask for FEC (`a=fmtp:<pt> useinbandfec=1`). See [Loss concealment](call-features.md#loss-concealment). |
| `denoise_engine` | `"rnnoise"` | The engine of [`denoise`](call-features.md#noise-suppression): `rnnoise`, or `dtln` ([DTLN](call-features.md#dtln), builds with the `dtln` feature; refused otherwise). |
| `opus_fec_loss` | `0` | The packet loss (percent, up to 30) the relay's own Opus encoders protect against with in-band FEC; `0` sends none. Each packet then carries a low-bitrate copy of the one before, for the receiver to rebuild a lost one. |

```toml
[audio]
conceal_loss = false
opus_fec_loss = 0
denoise_engine = "rnnoise"
```

## A complete example

A relay on a cloud server behind NAT, with an internal leg, metrics,
restarts and recording:

```toml
[control]
listen = ["10.0.0.5:2223"]

[[interface]]
name = "external"
address = "10.0.0.5"
advertise = "198.51.100.20"

[[interface]]
name = "internal"
address = "10.1.0.5"

[ports]
min = 20000
max = 40000

[sessions]
max = 4000
state_file = "/var/lib/rtpflux/state.json"

[metrics]
listen = ["10.0.0.5:9101"]

[recording]
dir = "/var/spool/rtpflux"
```
