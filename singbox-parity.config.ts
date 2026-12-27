/** Releases the kit knows, oldest first. The first one is what node-pro embeds (its go.mod), the last one the newest. */
export default {
  module: "github.com/sagernet/sing-box",
  releases: ["v1.14.10", "v1.14.11"],
  /** SINGBOX_TAGS of node-pro's Makefile. They decide which types the schema contains. */
  tags: [
    "with_quic",
    "with_wireguard",
    "with_gvisor",
    "with_openvpn",
    "with_openconnect",
    "with_utls",
    "with_acme",
    "with_cloudflared",
    "with_tailscale",
    "with_dhcp",
    "with_clash_api",
    "with_usbip",
    "with_naive_outbound",
    "with_purego"
  ]
} as const;
