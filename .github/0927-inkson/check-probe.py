import json,os,platform,subprocess
from importlib.metadata import version
from livekit import rtc, api
from aiohttp import ClientSession
assert rtc.Room and api.MuteRoomTrackRequest and ClientSession
assert subprocess.check_output([os.environ["COLAND_TEST_LIVEKIT_BIN"],"--version"],text=True).strip()=="livekit-server version 1.13.11"
print(json.dumps(dict(platform=platform.machine(),rtc=version("livekit"),api=version("livekit-api"),server="1.13.11")))
