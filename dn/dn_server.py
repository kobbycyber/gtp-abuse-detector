#!/usr/bin/env python3
"""Lab-local data-network responders for benign subscriber traffic.

ICMP echo is answered by the kernel. This process adds:
  TCP 80   HTTP/1.1 GET of /<n> returns n bytes (default 1,024)
  TCP 7    echo
  UDP 53, 123, 5001  echo (DNS-, NTP- and RTP-sized request/response pairs)
Everything stays on the internal n6 network; nothing here reaches the internet.
"""
import asyncio
import os

UDP_PORTS = [int(p) for p in os.environ.get("DN_UDP_PORTS", "53,123,5001").split(",")]


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        self.t.sendto(data, addr)


async def http(reader, writer):
    try:
        line = await asyncio.wait_for(reader.readline(), 5)
        while (await asyncio.wait_for(reader.readline(), 5)) not in (b"\r\n", b"\n", b""):
            pass
        parts = line.split()
        n = 1024
        if len(parts) > 1 and parts[1][1:].isdigit():
            n = min(int(parts[1][1:]), 10_000_000)
        body = (b"0123456789abcdef" * (n // 16 + 1))[:n]
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


async def echo_tcp(reader, writer):
    try:
        while data := await asyncio.wait_for(reader.read(65536), 30):
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


async def main():
    loop = asyncio.get_running_loop()
    for port in UDP_PORTS:
        await loop.create_datagram_endpoint(Echo, local_addr=("0.0.0.0", port))
    s1 = await asyncio.start_server(http, "0.0.0.0", 80)
    s2 = await asyncio.start_server(echo_tcp, "0.0.0.0", 7)
    print(f"[dn] HTTP :80, TCP echo :7, UDP echo {UDP_PORTS}", flush=True)
    async with s1, s2:
        await asyncio.gather(s1.serve_forever(), s2.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
