"""
Prints what the code of the panel makes of inbounds and hosts, as the reference for the exporters.
Run it in a checkout of panel-pro, and write the output to tests/fixtures/panel.json here:

    .venv/bin/python ../singbox-config-kit/scripts/panel-fixtures.py > ../singbox-config-kit/tests/fixtures/panel.json
"""

import asyncio, json, sys
sys.path.insert(0, ".")
from app.core import hosts as hosts_module
from app.models.host import BaseHost
from app.pro.singbox.core import SingBoxConfig
from app.subscription.links import StandardLinks
from app.subscription.share import process_host
from app.subscription.singbox import SingBoxConfiguration

USER = {
    "vless": {"id": "b831381d-6324-4d53-ad4f-8cda48b30811"},
    "vmess": {"id": "5e2bb1a0-7a4f-4c2f-9d0c-0c9d7a4f1b11"},
    "trojan": {"password": "p+/w =ü:x"},
    "shadowsocks": {"password": "user secret", "method": "chacha20-ietf-poly1305"},
    "hysteria": {"auth": "a:b/c?d"},
}
PRIVATE = "UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc"
REALITY = {"enabled": True, "server_name": "www.google.com", "reality": {"enabled": True, "handshake": {"server": "www.google.com", "server_port": 443}, "private_key": PRIVATE, "short_id": ["0123456789abcdef"]}}
TLS = {"enabled": True, "server_name": "example.com", "certificate_path": "/c.pem", "key_path": "/k.pem"}
K16, K32 = "MDEyMzQ1Njc4OWFiY2RlZg==", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

def inbound(type, port=443, **more):
    return {"type": type, "tag": "in", "listen": "::", "listen_port": port, **more}

CASES = [
    ("VLESS REALITY Vision", inbound("vless", flow="xtls-rprx-vision", tls=REALITY)),
    ("VLESS WebSocket TLS", inbound("vless", 8443, tls=TLS, transport={"type": "ws", "path": "/ws"})),
    ("VMess TCP", inbound("vmess", 8080)),
    ("Trojan TLS", inbound("trojan", 2083, tls=TLS)),
    ("Shadowsocks 2022", inbound("shadowsocks", 8388, method="2022-blake3-aes-128-gcm", password=K16)),
    ("Hysteria2", inbound("hysteria2", tls=TLS)),
    ("TUIC", inbound("tuic", 8443, congestion_control="bbr", tls={**TLS, "alpn": ["h3"]})),
    ("AnyTLS", inbound("anytls", 2087, tls=TLS)),
    ("Naive", inbound("naive", 2096, tls=TLS)),
    ("early data and host header", inbound("vless", tls=TLS, transport={"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"}, "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"})),
    ("httpupgrade", inbound("vmess", tls=TLS, transport={"type": "httpupgrade", "path": "/up", "host": "cdn.example.com"})),
    ("gRPC REALITY", inbound("trojan", tls=REALITY, transport={"type": "grpc", "service_name": "my svc"})),
    ("gRPC VMess", inbound("vmess", tls=TLS, transport={"type": "grpc", "service_name": "svc"})),
    ("HTTP/2", inbound("vless", tls=TLS, transport={"type": "http", "path": "/h2", "host": ["a.example.com"]})),
    ("plain HTTP", inbound("vless", transport={"type": "http", "path": "/h"})),
    ("ws without TLS", inbound("trojan", 80, transport={"type": "ws"})),
    ("Shadowsocks AEAD", inbound("shadowsocks", method="aes-256-gcm")),
    ("Shadowsocks 2022 long key", inbound("shadowsocks", method="2022-blake3-aes-256-gcm", password=K32)),
    ("Hysteria2 with obfs", inbound("hysteria2", tls=TLS, obfs={"type": "salamander", "password": "ob fs"})),
    ("Naive over QUIC", inbound("naive", network="udp", tls=TLS)),
    ("AnyTLS REALITY", inbound("anytls", tls=REALITY)),
    ("TUIC default congestion", inbound("tuic", tls=TLS)),
    ("host changes everything", inbound("vless", tls=TLS, transport={"type": "ws", "path": "/ws"}), dict(address={"2001:db8::1"}, port=2053, sni={"sni.example.com"}, host={"host.example.com"}, path="/other", alpn=["h2", "http/1.1"], fingerprint="firefox", allowinsecure=True, pinned_peer_cert_sha256="ab" * 32)),
    ("insecure TUIC", inbound("tuic", tls=TLS), dict(allowinsecure=True)),
    ("insecure AnyTLS", inbound("anytls", tls=TLS), dict(allowinsecure=True, fingerprint="safari")),
    ("insecure Hysteria2", inbound("hysteria2", tls=TLS), dict(allowinsecure=True, port=8443)),
    ("naïve remark 🚀 #1", inbound("trojan", tls=TLS), {}),
]

async def main():
    out = []
    for name, item, *rest in CASES:
        host_over = rest[0] if rest else {}
        core = SingBoxConfig({"inbounds": [json.loads(json.dumps(item))], "outbounds": [{"type": "direct"}]})
        async def get(tag):
            return core.inbounds_by_tag[tag]
        hosts_module.core_manager.get_inbound_by_tag = get
        host = BaseHost(remark=name, inbound_tag="in", priority=1, **{"address": {"server.example.com"}, **host_over})
        data = await hosts_module._prepare_subscription_inbound_data(host)
        row = {"name": name, "inbound": item, "host": {k: sorted(v) if isinstance(v, set) else v for k, v in host_over.items()}}
        for key, conf in (("outbound", SingBoxConfiguration()), ("link", StandardLinks())):
            got, settings = await process_host(data, {}, ["in"], USER)
            conf.add(remark=name, address=got.address, inbound=got, settings=settings)
            row[key] = conf.config["outbounds"][0] if key == "outbound" else conf.links[0]
        out.append(row)
    print(json.dumps({"user": USER, "cases": out}, ensure_ascii=False, indent=2))

asyncio.run(main())
