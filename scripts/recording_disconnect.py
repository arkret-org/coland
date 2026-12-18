"""Private LiveKit room control for Coland's trusted recording supervisor.

Use only with the configured SFU origin and the locally issued lease. The
recorder must never receive the API secret or a room-administration token.
"""
import base64
import hmac
import http.client
import json
import time
from urllib.parse import urlsplit


def _encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def disconnect(origin, api_key, secret, lease):
    url = urlsplit(origin)
    if (url.username or url.password or url.path not in ("", "/") or url.query
            or url.fragment or not url.hostname or not (url.scheme == "https"
            or (url.scheme == "http" and url.hostname == "127.0.0.1"))):
        raise ValueError("invalid configured SFU")
    if len(secret) < 32 or not api_key:
        raise ValueError("missing issuer")
    header, payload, signature = lease["token"].split(".")
    signed = (header + "." + payload).encode()
    if not hmac.compare_digest(signature, _encode(hmac.digest(secret.encode(), signed, "sha256"))):
        raise PermissionError("not an issued credential")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    identity, room = claims["sub"], claims["video"]["room"]
    if (claims["iss"] != api_key or identity != lease["participant"] or room != lease["room"]
            or not identity or not room or claims["video"] != {
                "room": room, "roomJoin": True, "canSubscribe": True, "canPublish": False,
                "canPublishData": False, "hidden": False, "recorder": False}):
        raise PermissionError("unexpected participant")
    # Expiration alone does not terminate a previously established connection.
    now = int(time.time())
    auth = {"iss": api_key, "nbf": now, "iat": now, "exp": now + 15,
            "video": {"roomAdmin": True, "room": room}}
    message = _encode(b'{"alg":"HS256","typ":"JWT"}') + "." + _encode(json.dumps(auth).encode())
    token = message + "." + _encode(hmac.digest(secret.encode(), message.encode(), "sha256"))

    def call(method, data):
        transport = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        connection = transport(url.hostname, url.port, timeout=2)
        try:
            connection.request("POST", "/twirp/livekit.RoomService/" + method,
                               json.dumps(data), {"Authorization": "Bearer " + token,
                                                  "Content-Type": "application/json"})
            reply = connection.getresponse()
            if reply.status != 200:
                raise RuntimeError(f"LiveKit {method} rejected ({reply.status})")
            return json.loads(reply.read(1048576))
        finally:
            connection.close()

    def present():
        result = call("ListParticipants", {"room": room})
        return any(item["identity"] == identity for item in result.get("participants", []))

    if not present():
        return False
    call("RemoveParticipant", {"room": room, "identity": identity})
    for _ in range(20):
        if not present():
            return True
        time.sleep(.05)
    raise RuntimeError("old subscriber still present")
