/** What a client logs in with. Which fields a protocol uses depends on the inbound. */
export type ClientLogin = {
  readonly uuid?: string;
  readonly username?: string;
  readonly password?: string;
  readonly flow?: string;
};

/** How clients reach an inbound, like a host in the panel. Everything but the address comes from the inbound when left out. */
export type ClientHost = {
  readonly address: string;
  readonly port?: number;
  /** The name of the outbound. */
  readonly tag?: string;
  readonly serverName?: string;
  /** The Host header of ws, httpupgrade and http. */
  readonly host?: string;
  readonly path?: string;
  readonly alpn?: readonly string[];
  /** The browser whose TLS the client copies. */
  readonly fingerprint?: string;
  /** Turns the check of the certificate off, such as for a self-signed one. */
  readonly allowInsecure?: boolean;
};
