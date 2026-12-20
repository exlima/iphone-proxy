#!/usr/bin/env python3
# phone_proxy.py - shares the iPhone's mobile data with a Mac over USB.
#
# Runs inside the iSH app on the iPhone. The Mac connects through the USB
# cable (iproxy) and sends everything here: normal connections (TCP) and,
# for calls, UDP packed into TCP ("udp_over_tcp" in sing-box).
#
# Copyright (c) 2026 Daniel Kovacs. MIT License.
# Python 3.7+ standard library only.
#
# Usage:  python3 phone_proxy.py --port 8888

import argparse
import asyncio
import ipaddress
import socket
import struct
import time

UOT_HOST = "sp.v2.udp-over-tcp.arpa"   # sing-box UDP-over-TCP, version 2
BUFFER = 64 * 1024
TIMEOUT = 15


def log(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


# ------------------------------------------------------------------ addresses

async def read_address(reader, ipv4, ipv6, domain):
    kind = (await reader.readexactly(1))[0]
    if kind == ipv4:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif kind == ipv6:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif kind == domain:
        size = (await reader.readexactly(1))[0]
        host = (await reader.readexactly(size)).decode()
    else:
        raise ValueError("unknown address type")
    port = struct.unpack("!H", await reader.readexactly(2))[0]
    return host, port


def pack_udp_address(host, port):
    if host.startswith("::ffff:"):
        host = host[7:]
    ip = ipaddress.ip_address(host)
    kind = b"\x00" if ip.version == 4 else b"\x01"
    return kind + ip.packed + struct.pack("!H", port)


def socks_reply(code):
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


# ------------------------------------------------------------------------ TCP

async def copy(reader, writer):
    try:
        while True:
            data = await reader.read(BUFFER)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


async def tcp(reader, writer, host, port):
    try:
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        writer.write(socks_reply(4))
        return
    writer.write(socks_reply(0))
    await writer.drain()
    log("TCP  %s:%d" % (host, port))
    await asyncio.gather(copy(reader, remote_writer), copy(remote_reader, writer))


# ------------------------------------------------------------------------ UDP

class UDPReceiver(asyncio.DatagramProtocol):
    def __init__(self, deliver):
        self.deliver = deliver

    def datagram_received(self, data, addr):
        self.deliver(data, addr)

    def error_received(self, exc):
        pass


async def udp(reader, writer):
    loop = asyncio.get_event_loop()
    connected = (await reader.readexactly(1))[0] != 0
    target = await read_address(reader, 1, 4, 3)
    sockets = {}
    names = {}

    def deliver(data, addr):
        head = b"" if connected else pack_udp_address(addr[0], addr[1])
        try:
            writer.write(head + struct.pack("!H", len(data)) + data)
        except Exception:
            pass

    async def send(host, port, data):
        if host not in names:
            try:
                ipaddress.ip_address(host)
                names[host] = host
            except ValueError:
                info = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
                names[host] = info[0][4][0]
        ip = names[host]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        if family not in sockets:
            sockets[family], _ = await loop.create_datagram_endpoint(
                lambda: UDPReceiver(deliver), family=family)
        sockets[family].sendto(data, (ip, port))

    log("UDP  %s:%d" % target)
    try:
        while True:
            if connected:
                host, port = target
            else:
                host, port = await read_address(reader, 0, 1, 2)
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            data = await reader.readexactly(size)
            try:
                await send(host, port, data)
            except OSError:
                pass
    except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
        pass
    finally:
        for sock in sockets.values():
            sock.close()


# ---------------------------------------------------------------------- SOCKS5

async def handle(reader, writer):
    try:
        version, count = await reader.readexactly(2)
        methods = await reader.readexactly(count)
        if version != 5 or 0 not in methods:
            writer.write(b"\x05\xff")
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        version, command, _ = await reader.readexactly(3)
        host, port = await read_address(reader, 1, 4, 3)
        if command != 1:
            writer.write(socks_reply(7))
        elif host == UOT_HOST:
            writer.write(socks_reply(0))
            await writer.drain()
            await udp(reader, writer)
        else:
            await tcp(reader, writer, host, port)
    except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
        pass
    finally:
        try:
            await writer.drain()
        except Exception:
            pass
        writer.close()


async def main():
    parser = argparse.ArgumentParser(description="iPhone proxy for the Mac")
    parser.add_argument("--port", type=int, default=8888)
    port = parser.parse_args().port
    server = await asyncio.start_server(handle, "0.0.0.0", port, limit=BUFFER)
    log("Proxy listening on port %d (TCP + UDP for calls)" % port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
