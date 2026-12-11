# LiveKit 1.13.10 media controls

The Arkret admission hook builds against LiveKit tag `v1.13.10` at commit
`e5655ac20267fa5005dccaf3f0e3bfc3ea688c07`. Use Go 1.26 and apply
`livekit-v1.13.10-arkret-admission.patch` from this directory to a clean source
checkout. Run `git apply --check <patch>` before `git apply <patch>`, then build
`go build -o <output> ./cmd/server` from the LiveKit checkout.

`livekit-v1.13.10-arkret-exact-track.patch` adds the room-node control primitive
on top of the admission patch. Apply both patches to run the independent
exact-track probe with `--guard --exact-track`. The probe checks the room-node
primitive with an isolated authority. Coland still requires verified capability
and a durable, accepted intent before using this control for a moderation Event.

Apply `livekit-v1.13.10-arkret-roster.patch` after those two patches to inspect
continuous empty-roster evidence with `--guard --exact-track --roster`. The
private observation identifies the room instance and join sequence. A join and
leave between polls changes the sequence and the empty interval. A missing room
produces an unavailable observation, so backend cleanup supplies no empty
interval for a Call lifecycle transition.

Apply `livekit-v1.13.10-arkret-retired-capture.patch` after the roster patch
to enforce the capture fence on new connections. The exact-track probe uses
`--guard --exact-track --durable-track` for a complete reconnect and adds
`--restart-sfu` to restart the owning SFU process. Use `--durable-source
screen_share` to stop the screen instead of the microphone in these checks.
The probe's authority keeps capture IDs outside the SFU process. Coland must
persist these IDs with the accepted stop intent and return the retired IDs
for that room and admission in the authenticated callback.

Configure the patched room nodes with `ARKRET_MEDIA_ADMISSION_URL` set to the
Coland deployment's `/_coland/media/livekit/admission` endpoint. The callback
requires HTTPS, with HTTP available for literal loopback addresses. Set
`ARKRET_MEDIA_ADMISSION_TOKEN` on the room nodes and
`COLAND_LIVEKIT_ADMISSION_TOKEN_FILE` on Coland to the same high-entropy secret.
Keep the callback on the private service network or restrict ingress to the
room nodes. Coland's `COLAND_LIVEKIT_EXECUTION_CONNECT_URL` must equal the
accepted focus's `connect_url`. Signing still uses the existing LiveKit API
key and secret.

Arkret room nodes verify new joins and signal resumes before admitting them.
Each open session rechecks its own admission once per second. A refusal or
unavailable authority closes the exact participant SID. The Coland callback
checks the accepted room, original roster Join, current call and focus,
the original device authorization and the current media permissions. The
callback identifies the admission by opaque room and participant identity,
and checks the backend's signed publishing grants against the accepted media.

To reproduce the SFU checks, install `livekit==1.3.0` and
`livekit-api==2.0.1` in an isolated Python environment. Run:

```sh
python -B deploy/livekit/verify_admission.py --server <official-bin> --artifacts <artifact-dir>
python -B deploy/livekit/verify_admission.py --server <patched-bin> --artifacts <artifact-dir> --guard
```

The probe starts its own loopback SFU and authority stub, connects actual
WebRTC peers and measures audio delivery. Use the Coland PostgreSQL tests
for acceptance of the authoritative call and device evidence.
