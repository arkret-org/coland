"""Exercise the pinned SFU over real loopback WebRTC with an isolated authority."""
import argparse
import asyncio
from array import array
import contextlib
import json
from math import pi, sin
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

from aiohttp import ClientSession, web
from livekit import api, rtc
from livekit.rtc._proto.room_pb2 import SIMULATE_NODE_FAILURE, SIMULATE_SIGNAL_RECONNECT

TONE = array('h', [int(14000 * sin(2 * pi * i / 60)) for i in range(480)]).tobytes()


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as lease:
        lease.bind(('127.0.0.1', 0))
        return lease.getsockname()[1]


async def count_audio(track, counters, identity):
    async with contextlib.aclosing(rtc.AudioStream(track)) as audio:
        async for event in audio:
            if max(event.frame.data) > 3000:
                counters[identity] += 1


async def until(check, description):
    for _ in range(120):
        if check():
            return
        await asyncio.sleep(0.05)
    raise AssertionError(description)


async def run(binary, artifacts, guarded, exact_track, roster, durable_track=False, restart_sfu=False,
              durable_source='audio'):
    key = secrets.token_hex(16)
    secret = secrets.token_hex(32)
    signal_port = port()
    config = {
        'port': signal_port,
        'bind_addresses': ['127.0.0.1'],
        'keys': {key: secret},
        'logging': {'level': 'error'},
        'room': {'enable_remote_unmute': True},
        'rtc': {'tcp_port': port(), 'udp_port': port(socket.SOCK_DGRAM),
                'node_ip': '127.0.0.1', 'use_external_ip': False},
    }
    http = f'http://127.0.0.1:{signal_port}'
    url = f'ws://127.0.0.1:{signal_port}'
    room_name = 'ak_call_0123456789abcdef'
    permit_token = secrets.token_hex(32)
    authority_port = port()
    permitted = {'observer', 'revoked', 'unaffected', 'resume', 'renewed'}
    unavailable = set()
    deny_resumes = set()
    retired_cids = []
    observed = []

    async def admission(request):
        if request.headers.get('Authorization') != 'Bearer ' + permit_token:
            return web.Response(status=401)
        body = await request.json()
        assert body['room'] == room_name
        identity, operation = body['identity'], body['operation']
        assert body['media'] == {'audio': True, 'video': False,
                                 'screen': exact_track and identity == 'revoked'}
        observed.append((identity, operation))
        if identity in unavailable:
            return web.Response(status=503)
        if identity in deny_resumes and operation == 'resume':
            permitted.discard(identity)
        if durable_track and identity in permitted:
            return web.json_response({'retired_cids': retired_cids if identity == 'revoked' else []})
        return web.Response(status=204 if identity in permitted else 403)

    def token(identity):
        sources = ['microphone']
        if exact_track and identity == 'revoked':
            sources.append('screen_share')
        return (api.AccessToken(key, secret).with_identity(identity)
                .with_grants(api.VideoGrants(room_join=True, room=room_name,
                                            can_publish_sources=sources)).to_jwt())

    observer, revoked, unaffected, retry, resuming = (rtc.Room() for _ in range(5))
    counters = {'revoked': 0, 'unaffected': 0}
    incoming = {'unaffected': 0}
    screen_frames = 0
    remote_publications = {}
    tasks = []
    disconnected = asyncio.Event()
    reconnected = asyncio.Event()
    target_reconnected = asyncio.Event()

    @observer.on('track_subscribed')
    def on_track(track, publication, participant):
        remote_publications[publication.sid] = publication
        if isinstance(track, rtc.RemoteVideoTrack):
            async def consume():
                nonlocal screen_frames
                async with contextlib.aclosing(rtc.VideoStream(track)) as video:
                    async for _ in video:
                        screen_frames += 1

            tasks.append(asyncio.create_task(consume()))
            return
        if participant.identity in counters:
            tasks.append(asyncio.create_task(count_audio(track, counters, participant.identity)))

    @revoked.on('disconnected')
    def on_disconnect(*_):
        disconnected.set()

    @revoked.on('reconnected')
    def on_target_reconnect():
        target_reconnected.set()

    @resuming.on('reconnected')
    def on_reconnect():
        reconnected.set()

    @revoked.on('track_subscribed')
    def on_incoming(track, publication, participant):
        if participant.identity in incoming:
            tasks.append(asyncio.create_task(count_audio(track, incoming, participant.identity)))

    if guarded:
        app = web.Application()
        app.router.add_post('/check', admission)
        authority = web.AppRunner(app)
        await authority.setup()
        await web.TCPSite(authority, '127.0.0.1', authority_port).start()

    with tempfile.TemporaryDirectory(dir=artifacts, prefix='owned-sfu-') as directory:
        path = Path(directory) / 'server.yaml'
        path.write_text(json.dumps(config), encoding='utf-8')
        env = {**os.environ}
        if guarded:
            env.update(ARKRET_MEDIA_ADMISSION_TOKEN=permit_token,
                       ARKRET_MEDIA_ADMISSION_URL=f'http://127.0.0.1:{authority_port}/check')
        log_path = artifacts / ('guarded-server.log' if guarded else 'stock-server.log')

        def start_server(log_mode):
            with log_path.open(log_mode) as log:
                return subprocess.Popen([binary, '--config', path], env=env,
                                        stdout=log, stderr=subprocess.STDOUT)

        async def wait_for_server(process):
            for _ in range(120):
                assert process.poll() is None, 'owned SFU exited on startup'
                try:
                    _, writer = await asyncio.open_connection('127.0.0.1', signal_port)
                    writer.close()
                    await writer.wait_closed()
                    return
                except OSError:
                    await asyncio.sleep(0.05)
            raise TimeoutError('owned SFU did not start')

        server = start_server('wb')
        try:
            await wait_for_server(server)
            old_token = token('revoked')
            for room, credential in [(observer, token('observer')), (revoked, old_token),
                                     (unaffected, token('unaffected'))]:
                await room.connect(url, credential)

            async def publish(room):
                source = rtc.AudioSource(48000, 1)
                track = rtc.LocalAudioTrack.create_audio_track('voice', source)
                publication = await room.local_participant.publish_track(
                    track, rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_MICROPHONE))

                async def capture():
                    while room.isconnected():
                        await source.capture_frame(rtc.AudioFrame(TONE, 48000, 1, 480))
                        await asyncio.sleep(0.01)

                tasks.append(asyncio.create_task(capture()))
                return publication

            old_track = await publish(revoked)
            await publish(unaffected)
            await until(lambda: min(counters.values()) >= 10, 'observer did not receive both tracks')
            await until(lambda: incoming['unaffected'] >= 10, 'target did not receive audio')
            async with api.LiveKitAPI(http, key, secret) as client:
                room_service = client.room
                target = api.RoomParticipantIdentity(room=room_name, identity='revoked')
                info = await room_service.get_participant(target)
                assert any(track.sid == old_track.sid for track in info.tracks)
                old_participant_sid = info.sid
                print('stock authenticated GetParticipant: real participant and track SID confirmed', flush=True)
                for muted in (True, False):
                    info = await room_service.mute_published_track(api.MuteRoomTrackRequest(
                        room=room_name, identity='revoked', track_sid=old_track.sid, muted=muted))
                    assert info.track.sid == old_track.sid and info.track.muted == muted
                before = counters['revoked']
                await until(lambda: counters['revoked'] > before + 10, 'unmuted track did not resume')
                print('stock MutePublishedTrack: same SID resumed real audio after unmute', flush=True)
                if exact_track:
                    async def publish_screen():
                        source = rtc.VideoSource(64, 64)
                        screen = rtc.LocalVideoTrack.create_video_track('screen', source)
                        publication = await revoked.local_participant.publish_track(
                            screen, rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_SCREENSHARE))
                        frame = rtc.VideoFrame(64, 64, rtc.VideoBufferType.RGBA, b'\x80\x20\x40\xff' * (64 * 64))

                        async def capture_screen():
                            while revoked.isconnected():
                                source.capture_frame(frame)
                                await asyncio.sleep(0.05)

                        tasks.append(asyncio.create_task(capture_screen()))
                        return publication

                    screen_pub = await publish_screen()
                    await until(lambda: screen_frames >= 5, 'observer did not receive screen frames')
                    url_control = f'{http}/_arkret_media/exact_track'
                    stop_screen = durable_track and durable_source == 'screen_share'
                    stopped_kind = 'screen_share' if stop_screen else 'audio'
                    kept_kind = 'audio' if stop_screen else 'screen_share'
                    stopped_sid = screen_pub.sid if stop_screen else old_track.sid
                    exact = {'room': room_name, 'identity': 'revoked', 'participant_sid': old_participant_sid,
                             'track_sid': stopped_sid, 'source': stopped_kind, 'operation': 'verify'}
                    auth = {'X-Arkret-Execution-Token': permit_token}

                    def frames(kind):
                        return counters['revoked'] if kind == 'audio' else screen_frames

                    async with ClientSession() as control:
                        async def apply(data, expected, headers=auth):
                            async with control.post(url_control, json=data, headers=headers) as response:
                                assert response.status == expected, (response.status, expected)

                        await apply(exact, 401, {})
                        await apply({**exact, 'participant_sid': 'PA_wrong'}, 404)
                        await apply({**exact, 'source': kept_kind}, 409)
                        async with control.post(url_control, json={**exact, 'participant_sid': ''}, headers=auth) as response:
                            assert response.status == 200
                            publication = await response.json()
                            assert publication['participant_sid'] == old_participant_sid
                        await apply(exact, 204)
                        await apply({**exact, 'operation': 'stop'}, 204)
                        await asyncio.sleep(0.75)
                        before_audio, before_other = counters['revoked'], counters['unaffected']
                        before_stop, before_kept = frames(stopped_kind), frames(kept_kind)
                        remote_publications[stopped_sid].set_subscribed(True)
                        await until(lambda: counters['unaffected'] > before_other + 20 and frames(kept_kind) > before_kept + 4,
                                    'exact track stop changed other forwarding')
                        assert frames(stopped_kind) == before_stop, 'old capture returned after resubscribe'
                        if durable_track:
                            retired_cids.extend(publication['capture_ids'])
                            assert retired_cids
                            if restart_sfu:
                                server.terminate()
                                await asyncio.to_thread(server.wait, 10)
                                server = start_server('ab')
                                await wait_for_server(server)
                            else:
                                await revoked.simulate_scenario(SIMULATE_NODE_FAILURE)
                            await asyncio.wait_for(target_reconnected.wait(), 15)
                            assert revoked.local_participant.sid != old_participant_sid
                            before_kept = frames(kept_kind)
                            await until(lambda: frames(kept_kind) > before_kept + 4,
                                        'other track did not survive the complete reconnect')
                            assert frames(stopped_kind) == before_stop, 'old capture returned after complete reconnect'
                            await apply({**exact, 'operation': 'stop'}, 404)
                            fresh = await publish_screen() if stop_screen else await publish(revoked)
                            assert fresh.sid != stopped_sid
                            await until(lambda: frames(stopped_kind) > before_stop + 10,
                                        'explicit fresh capture did not flow after reconnect')
                            recovery = 'SFU process restart' if restart_sfu else 'full reconnect'
                            print(f'durable track fence: {recovery} blocked old {stopped_kind}, other track and fresh capture forwarded', flush=True)
                            return
                        await revoked.simulate_scenario(SIMULATE_SIGNAL_RECONNECT)
                        await asyncio.wait_for(target_reconnected.wait(), 10)
                        assert revoked.local_participant.sid == old_participant_sid
                        before_screen = screen_frames
                        await until(lambda: screen_frames > before_screen + 4, 'screen did not survive authorized resume')
                        if counters['revoked'] != before_audio:
                            after_resume = await room_service.get_participant(target)
                            track_ids = [(track.sid, track.name, track.source) for track in after_resume.tracks]
                            raise AssertionError(f'old capture returned after signal resume, old SID={old_track.sid}, current={track_ids}')
                        fresh = await publish(revoked)
                        assert fresh.sid != old_track.sid
                        await apply({**exact, 'operation': 'stop'}, 204)
                        await until(lambda: counters['revoked'] > before_audio + 10, 'fresh audio was stopped')
                        await apply({**exact, 'track_sid': screen_pub.sid, 'source': 'screen_share', 'operation': 'stop'}, 204)
                        await asyncio.sleep(0.75)
                        before_screen, before_audio = screen_frames, counters['revoked']
                        remote_publications[screen_pub.sid].set_subscribed(True)
                        await until(lambda: counters['revoked'] > before_audio + 20, 'screen stop changed fresh audio')
                        assert screen_frames == before_screen, 'old screen was forwarded on resubscribe'
                    print('guarded exact track: audio and screen each stopped, other tracks and fresh SID continued', flush=True)
                if guarded:
                    permitted.remove('revoked')
                else:
                    await room_service.remove_participant(target)
                await asyncio.wait_for(disconnected.wait(), 5)
                await until(lambda: 'revoked' not in observer.remote_participants, 'observer retained removed target')
                # Let the receiver drain samples already queued before it saw the leave.
                await asyncio.sleep(0.75)
                before = counters.copy()
                received_before = incoming['unaffected']
                await until(lambda: counters['unaffected'] > before['unaffected'] + 20,
                            'unaffected audio stopped')
                assert counters['revoked'] == before['revoked'], 'removed audio still forwarded'
                assert incoming['unaffected'] == received_before, 'removed target still received audio'
                if guarded:
                    assert ('revoked', 'active') in observed
                    print('guarded renewal: disconnected target, stopped audio, other audio continued', flush=True)
                    try:
                        await retry.connect(url, old_token)
                    except rtc.ConnectError:
                        assert observed.count(('revoked', 'join')) >= 2
                    else:
                        raise AssertionError('revoked token obtained a new connection')
                    print('guarded join: identical valid token refused before admission', flush=True)
                    await resuming.connect(url, token('resume'))
                    await publish(resuming)
                    await until(lambda: 'resume' in observer.remote_participants, 'resume fixture did not join')
                    sid = resuming.local_participant.sid
                    await resuming.simulate_scenario(SIMULATE_SIGNAL_RECONNECT)
                    await asyncio.wait_for(reconnected.wait(), 10)
                    assert resuming.local_participant.sid == sid
                    print('guarded resume: currently authorized session retained its connection SID', flush=True)
                    attempts = observed.count(('resume', 'resume'))
                    deny_resumes.add('resume')
                    await resuming.simulate_scenario(SIMULATE_SIGNAL_RECONNECT)
                    await until(lambda: observed.count(('resume', 'resume')) > attempts,
                                'did not exercise signal resume')
                    await until(lambda: 'resume' not in observer.remote_participants, 'denied resume remained connected')
                    print('guarded resume: signal-only resume checked and refused', flush=True)
                    await retry.connect(url, token('renewed'))
                    await until(lambda: 'renewed' in observer.remote_participants, 'new authorized identity absent')
                    assert ('renewed', 'join') in observed
                    print('guarded join: different authorized admission unaffected', flush=True)
                    unavailable.add('renewed')
                    await until(lambda: 'renewed' not in observer.remote_participants,
                                'unconfirmed authority left an active connection')
                    assert 'unaffected' in observer.remote_participants
                    print('guarded renewal: unavailable authority isolated to the affected admission', flush=True)
                    if roster:
                        url_roster = f'{http}/_arkret_media/roster'
                        async with ClientSession() as control:
                            async def observe(room=room_name, expected=200):
                                async with control.get(url_roster, params={'room': room},
                                                       headers={'X-Arkret-Execution-Token': permit_token}) as response:
                                    assert response.status == expected
                                    if expected == 200:
                                        return await response.json()

                            present = await observe()
                            assert present['participants'] > 0 and 'empty_since' not in present
                            for room in (observer, unaffected, retry, resuming):
                                await room.disconnect()
                            for _ in range(120):
                                empty = await observe()
                                if empty['participants'] == 0:
                                    break
                                await asyncio.sleep(0.05)
                            else:
                                raise AssertionError('room did not become empty')
                            assert empty['room_sid'] == present['room_sid']
                            assert empty['room_instance'] == present['room_instance']
                            assert empty['empty_since'] == (await observe())['empty_since']
                            intervening = rtc.Room()
                            try:
                                await intervening.connect(url, token('unaffected'))
                            finally:
                                await intervening.disconnect()
                            for _ in range(120):
                                next_empty = await observe()
                                if next_empty['participants'] == 0 and next_empty['join_sequence'] > empty['join_sequence']:
                                    break
                                await asyncio.sleep(0.05)
                            else:
                                raise AssertionError('rejoin did not replace the empty interval')
                            assert next_empty['empty_since'] > empty['empty_since']
                            assert next_empty['room_sid'] == empty['room_sid']
                            assert next_empty['room_instance'] == empty['room_instance']
                            await observe('ak_call_ffffffffffffffff', 404)
                        print('guarded roster: empty anchor stable, intervening leg replaces it, missing room refused', flush=True)
                else:
                    print('stock RemoveParticipant: disconnected target, stopped audio, other audio continued', flush=True)
                    await retry.connect(url, old_token)
                    assert retry.local_participant.sid != old_participant_sid
                    before = counters['revoked']
                    await publish(retry)
                    await until(lambda: counters['revoked'] > before + 10, 'rejoined audio did not forward')
                    print('stock admission: identical valid token rejoined and forwarded new audio', flush=True)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for room in (retry, observer, revoked, unaffected, resuming):
                await room.disconnect()
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            if guarded:
                await authority.cleanup()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--guard', action='store_true')
    parser.add_argument('--exact-track', action='store_true')
    parser.add_argument('--roster', action='store_true')
    parser.add_argument('--durable-track', action='store_true')
    parser.add_argument('--restart-sfu', action='store_true')
    parser.add_argument('--durable-source', choices=('audio', 'screen_share'), default='audio')
    args = parser.parse_args()
    if (args.exact_track or args.roster) and not args.guard:
        parser.error('--exact-track and --roster require --guard')
    if args.durable_track and not args.exact_track:
        parser.error('--durable-track requires --exact-track')
    if args.restart_sfu and not args.durable_track:
        parser.error('--restart-sfu requires --durable-track')
    args.artifacts.mkdir(exist_ok=True, parents=True)
    asyncio.run(asyncio.wait_for(run(args.server.resolve(), args.artifacts, args.guard,
                                     args.exact_track, args.roster, args.durable_track,
                                     args.restart_sfu, args.durable_source), timeout=60))
