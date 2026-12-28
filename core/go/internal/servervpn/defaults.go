package servervpn

// DefaultTunnelSubnet is the IPv4 subnet used by the UPN2 raw tunnel when the
// server configuration does not set ipv4_subnet. It matches the profile
// default (10.88.0.0/24) advertised by the wizard and the clients.
const DefaultTunnelSubnet = "10.88.0.0/24"
