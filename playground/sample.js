// Made-up servers and keys. No real server uses them.
const node = { certificate_path: "/var/lib/pg-node/certs/ssl_cert.pem", key_path: "/var/lib/pg-node/certs/ssl_key.pem" };

export const savedConfig = {
  log: { level: "warn", timestamp: true },
  dns: {
    servers: [
      { type: "https", tag: "dns-cloudflare", server: "1.1.1.1" },
      { type: "local", tag: "dns-local" }
    ],
    rules: [{ domain_suffix: [".ir"], action: "route", server: "dns-local" }],
    final: "dns-cloudflare",
    strategy: "prefer_ipv4"
  },
  inbounds: [
    {
      type: "vless", tag: "vless-reality", listen: "::", listen_port: 443, flow: "xtls-rprx-vision",
      tls: { enabled: true, server_name: "www.google.com", reality: { enabled: true, handshake: { server: "www.google.com", server_port: 443 }, private_key: "BLcyVN4YahwYKP46wPVO8t60tX6k3En7Nmqz_JjDiII", short_id: ["cd091eb89e610296"] } }
    },
    { type: "hysteria2", tag: "hysteria2", listen: "::", listen_port: 443, up_mbps: 500, down_mbps: 500, obfs: { type: "salamander", password: "n3j_g1vajloknPnTOQBtfg" }, tls: { enabled: true, server_name: "vpn.example.com", alpn: ["h3"], ...node } },
    { type: "vless", tag: "vless-cdn", listen: "::", listen_port: 8443, transport: { type: "ws", path: "/ws" }, tls: { enabled: true, server_name: "cdn.example.com", ...node } },
    { type: "trojan", tag: "trojan", listen: "::", listen_port: 2083, tls: { enabled: true, server_name: "vpn.example.com", ...node } },
    { type: "shadowsocks", tag: "shadowsocks", listen: "::", listen_port: 8388, method: "2022-blake3-aes-128-gcm", password: "LMV7czHPgTsNYKLgXy+trw==" }
  ],
  outbounds: [
    { type: "direct", tag: "direct" },
    { type: "urltest", tag: "exit-fastest", outbounds: ["exit-nl", "exit-de"], interval: "3m" },
    { type: "vless", tag: "exit-nl", server: "nl.example.com", server_port: 443, uuid: "4aacc1e8-cd42-4cdb-b4a4-c40d7a17dba2", tls: { enabled: true, server_name: "nl.example.com", utls: { enabled: true, fingerprint: "chrome" } } },
    { type: "hysteria2", tag: "exit-de", server: "de.example.com", server_port: 443, password: "k8Qm2vXcT0uYp4RzW7eLhA", tls: { enabled: true, server_name: "de.example.com", alpn: ["h3"] } }
  ],
  route: {
    rules: [
      { action: "sniff" },
      { protocol: "dns", action: "hijack-dns" },
      { ip_is_private: true, action: "reject" },
      { protocol: "bittorrent", action: "reject" },
      { domain_suffix: [".ir"], action: "route", outbound: "direct" },
      { domain_suffix: ["openai.com", "chatgpt.com"], action: "route", outbound: "exit-fastest" }
    ],
    final: "direct",
    default_domain_resolver: "dns-local"
  }
};

// The preview opens in the middle of an edit: Trojan moves to another port.
export const openConfig = { ...savedConfig, inbounds: savedConfig.inbounds.map((item) => (item.tag === "trojan" ? { ...item, listen_port: 2087 } : item)) };

export const sampleUser = {
  vless: { id: "7c0e8a52-3f0b-4d5e-9d55-0d1f6a1b2c3d" },
  vmess: { id: "7c0e8a52-3f0b-4d5e-9d55-0d1f6a1b2c3d" },
  trojan: { password: "sample-user-password" },
  shadowsocks: { password: "sample-user-password" },
  hysteria: { auth: "sample-user-password" }
};

export const presetNotes = {
  "vless-reality": "Looks like a visit to another site. Needs no domain and no certificate.",
  "vless-ws": "Can run behind a CDN such as Cloudflare.",
  vmess: "For older apps. Runs without TLS.",
  trojan: "Looks like HTTPS. Needs a certificate.",
  shadowsocks: "Light, for TCP and UDP. No certificate.",
  hysteria2: "Over UDP. Stays fast when packets get lost.",
  tuic: "Over QUIC, with a quick start of connections.",
  anytls: "Hides the traces of TLS inside TLS.",
  naive: "Looks like the HTTPS traffic of Chrome."
};
