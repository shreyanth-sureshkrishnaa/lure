#!/usr/bin/env python3
"""
Lure SSH Sensor — Low-interaction SSH honeypot using Twisted/Conch.
Captures IP, username, password, and shell commands from attackers.
Logs to /app/logs/unified_log.json (JSON Lines format).
"""

import os
import json
import datetime
import base64

from twisted.cred import portal, checkers, credentials, error as cred_error
from twisted.conch import avatar, interfaces as conch_interfaces
from twisted.conch.ssh import factory, userauth, connection, keys, session, common
from twisted.internet import reactor, protocol, defer
from twisted.python import log, components
from zope import interface

import sys
log.startLogging(sys.stdout)

LOG_FILE = "/app/logs/unified_log.json"
HOST_KEY_FILE = "/app/host_key"

# ── Logging ──────────────────────────────────────────────────────────────────

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)


def log_event(ip: str, username: str, password: str, command: str = ""):
    entry = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "service": "SSH",
        "ip": ip,
        "username": username,
        "password": password,
        "command": command,
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[SSH] {ip} | {username}:{password} | cmd={command!r}")


# ── Key management ────────────────────────────────────────────────────────────

def get_host_key():
    """Return (or generate) a persistent RSA host key."""
    if not os.path.exists(HOST_KEY_FILE):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        with open(HOST_KEY_FILE, "wb") as f:
            f.write(pem)
    return keys.Key.fromFile(HOST_KEY_FILE)


# ── Avatar & Session ──────────────────────────────────────────────────────────

class HoneypotAvatar(avatar.ConchUser):
    """Fake shell session that captures every command typed."""

    def __init__(self, username: str, ip: str, password: str):
        avatar.ConchUser.__init__(self)
        self.username = username
        self.ip = ip
        self.password = password
        self.channelLookup[b"session"] = session.SSHSession

    def lookupChannel(self, channelType, windowSize, maxPacket, data):
        return super().lookupChannel(channelType, windowSize, maxPacket, data)


@interface.implementer(session.ISession)
class HoneypotSession:
    """Fake interactive session — accepts every command and logs it."""

    BANNER = (
        b"\r\n"
        b"Welcome to AcmeCorp Linux Server\r\n"
        b"Unauthorized access is prohibited and will be prosecuted.\r\n"
        b"\r\n"
    )
    PROMPT = b"$ "

    def __init__(self, avatar_obj):
        self.avatar = avatar_obj
        self.transport = None
        self._buf = b""

    def getPty(self, term, windowSize, attrs):
        pass

    def execCommand(self, proto, cmd):
        cmd_str = cmd.decode(errors="replace").strip()
        log_event(self.avatar.ip, self.avatar.username, self.avatar.password, cmd_str)
        proto.outReceived(b"bash: " + cmd + b": command not found\r\n")
        proto.processEnded(None)

    def openShell(self, transport):
        self.transport = transport
        transport.write(self.BANNER)
        transport.write(self.PROMPT)

    def dataReceived(self, data):
        if self.transport is None:
            return
        self.transport.write(data)  # echo
        self._buf += data
        while b"\r" in self._buf or b"\n" in self._buf:
            for delim in (b"\r\n", b"\r", b"\n"):
                if delim in self._buf:
                    line, self._buf = self._buf.split(delim, 1)
                    cmd = line.decode(errors="replace").strip()
                    if cmd:
                        log_event(
                            self.avatar.ip,
                            self.avatar.username,
                            self.avatar.password,
                            cmd,
                        )
                    self.transport.write(b"\r\n")
                    self.transport.write(self.PROMPT)
                    break

    def eofReceived(self):
        if self.transport:
            self.transport.loseConnection()

    def closed(self):
        pass

    def windowChanged(self, newWindowSize):
        pass


components.registerAdapter(HoneypotSession, HoneypotAvatar, session.ISession)


# ── Credential checker (accept everything) ────────────────────────────────────

@interface.implementer(checkers.ICredentialsChecker)
class AcceptAllChecker:
    credentialInterfaces = (credentials.IUsernamePassword,)

    # We store the latest IP so the avatar can access it.
    _last_ip: str = "unknown"
    _last_password: str = ""

    def requestAvatarId(self, creds):
        self._last_password = creds.password.decode(errors="replace")
        username = creds.username.decode(errors="replace")
        log_event(self._last_ip, username, self._last_password)
        return defer.succeed(creds.username)


# ── Realm ─────────────────────────────────────────────────────────────────────

@interface.implementer(portal.IRealm)
class HoneypotRealm:
    def __init__(self, checker: AcceptAllChecker):
        self._checker = checker

    def requestAvatar(self, avatarId, mind, *interfaces):
        if conch_interfaces.IConchUser in interfaces:
            username = avatarId.decode(errors="replace")
            av = HoneypotAvatar(username, self._checker._last_ip, self._checker._last_password)
            return conch_interfaces.IConchUser, av, lambda: None
        raise NotImplementedError("No supported interface")


# ── Factory ───────────────────────────────────────────────────────────────────

class HoneypotFactory(factory.SSHFactory):
    """SSH server factory that injects the attacker's IP into the checker."""

    def __init__(self, portal_obj, checker: AcceptAllChecker):
        self.portal = portal_obj
        self._checker = checker
        self.publicKeys = {b"ssh-rsa": get_host_key().public()}
        self.privateKeys = {b"ssh-rsa": get_host_key()}

    def buildProtocol(self, addr):
        proto = factory.SSHFactory.buildProtocol(self, addr)
        self._checker._last_ip = str(addr.host)
        return proto


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    checker = AcceptAllChecker()
    realm = HoneypotRealm(checker)
    p = portal.Portal(realm, [checker])
    f = HoneypotFactory(p, checker)

    port = int(os.getenv("SSH_PORT", "2222"))
    reactor.listenTCP(port, f)
    print(f"[SSH Sensor] Listening on port {port} …")
    reactor.run()


if __name__ == "__main__":
    main()
