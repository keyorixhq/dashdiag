package models

// WiFiInfo holds wireless interface health data.
type WiFiInfo struct {
	SSID      string  `json:"ssid,omitempty"`
	BSSID     string  `json:"bssid,omitempty"`
	SignalDBm int     `json:"signal_dbm,omitempty"` // e.g. -30 (higher = better; >-50 excellent)
	SignalPct int     `json:"signal_pct,omitempty"` // 0-100 from nmcli
	RateMbps  int     `json:"rate_mbps,omitempty"`  // current tx rate
	Channel   int     `json:"channel,omitempty"`
	FreqGHz   float64 `json:"freq_ghz,omitempty"`
	Band      string  `json:"band,omitempty"` // "2.4GHz" or "5GHz"
	Driver    string  `json:"driver,omitempty"`
}

type InterfaceInfo struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Up        bool   `json:"up"`
	RxDrops   uint64 `json:"rx_drops"`
	TxDrops   uint64 `json:"tx_drops"`
	RxErrors  uint64 `json:"rx_errors,omitempty"`
	TxErrors  uint64 `json:"tx_errors,omitempty"`
	RxPackets uint64 `json:"rx_packets,omitempty"` // denominator for the error-rate gate
	TxPackets uint64 `json:"tx_packets,omitempty"`
	SpeedMbps int    `json:"speed_mbps"`
	MTU       int    `json:"mtu,omitempty"` // 0 = unknown (older capture bundle)
	// CarrierChanges is /sys/class/net/<if>/carrier_changes (link up/down
	// transitions since boot); CarrierKnown distinguishes an unreadable file from 0.
	CarrierChanges uint64 `json:"carrier_changes,omitempty"`
	CarrierKnown   bool   `json:"carrier_known,omitempty"`
	// Physical is true when the interface has a backing /sys/class/net/<if>/device
	// (virtual links - bridges, veth, tun, bond - have none).
	Physical bool      `json:"physical,omitempty"`
	IsUSB    bool      `json:"is_usb,omitempty"`
	Driver   string    `json:"driver,omitempty"`
	WiFi     *WiFiInfo `json:"wifi,omitempty"` // non-nil for wireless interfaces
}

type NetworkInfo struct {
	Interfaces            []InterfaceInfo `json:"interfaces"`
	PrimaryInterface      string          `json:"primary_interface,omitempty"`
	PrimaryInterfaceDown  bool            `json:"primary_interface_down,omitempty"`
	GatewayPingMs         float64         `json:"gateway_ping_ms"`
	InternetPingMs        float64         `json:"internet_ping_ms"`
	DNSResolvesMs         float64         `json:"dns_resolves_ms"`
	DNSFailed             bool            `json:"dns_failed,omitempty"`
	GatewayPacketLossPct  float64         `json:"gateway_packet_loss_pct,omitempty"`
	InternetPacketLossPct float64         `json:"internet_packet_loss_pct,omitempty"`
	JitterMs              float64         `json:"jitter_ms,omitempty"`
	CloseWaitCount        int             `json:"close_wait_count"`
	NATDetected           bool            `json:"nat_detected"`
	ICMPBlocked           bool            `json:"icmp_blocked,omitempty"` // ICMP unavailable (e.g. no CAP_NET_RAW); TCP fallback used
	// ConnectivityProbeDisabled is true when the gateway/internet ping and DNS
	// resolution probe was skipped because DSD_OFFLINE was set, rather than
	// actually attempted and failed — distinguishes "not measured" from a real
	// "host appears offline" finding so DSD_OFFLINE never produces a false CRIT.
	ConnectivityProbeDisabled bool `json:"connectivity_probe_disabled,omitempty"`
	// InterfacesUnreadable is true when the interface list could not be read, so
	// an empty Interfaces slice means "could not look", not "no interfaces".
	InterfacesUnreadable bool `json:"interfaces_unreadable,omitempty"`
	// ConnectionsUnreadable is true when the TCP connection table could not be
	// read, leaving CloseWaitCount at 0 — the CLOSE_WAIT leak detector never ran.
	ConnectionsUnreadable bool `json:"connections_unreadable,omitempty"`
	// Deep metrics (populated by NetworkDeepCollector)
	TimeWaitCount    int     `json:"time_wait_count,omitempty"`    // TIME_WAIT sockets
	SynRetransCount  int     `json:"syn_retrans_count,omitempty"`  // TCPSynRetrans — SYN retransmissions
	ListenOverflows  int     `json:"listen_overflows,omitempty"`   // ListenOverflows — SYN backlog saturation
	RetransFailCount int     `json:"retrans_fail_count,omitempty"` // TCPRetransFail — persistent retransmit failures
	TCPOutSegs       int64   `json:"tcp_out_segs,omitempty"`       // /proc/net/snmp Tcp OutSegs (since boot)
	TCPRetransSegs   int64   `json:"tcp_retrans_segs,omitempty"`   // /proc/net/snmp Tcp RetransSegs (since boot)
	UptimeSec        float64 `json:"uptime_sec,omitempty"`         // host uptime — to rate-normalize the since-boot counters above
	// SockstatUnreadable is true when /proc/net/sockstat couldn't be read,
	// leaving TimeWaitCount at its zero value — indistinguishable from a
	// genuine 0 TIME_WAIT sockets without this flag (TimeWaitLevel(0) == "").
	SockstatUnreadable bool `json:"sockstat_unreadable,omitempty"`
	// NetstatUnreadable is true when /proc/net/netstat couldn't be read, or was
	// read but no well-formed "TcpExt:" row was found — leaving SynRetransCount/
	// ListenOverflows/RetransFailCount at their zero values, indistinguishable
	// from a genuinely quiet host (DeepTCPCounterLevel floors out at 0 == "").
	NetstatUnreadable bool    `json:"netstat_unreadable,omitempty"`
	ConntrackUsedPct  float64 `json:"conntrack_used_pct,omitempty"` // nf_conntrack fill %
	ConntrackMax      int     `json:"conntrack_max,omitempty"`      // nf_conntrack_max (0 = unknown)
	// TCPInUse is the "inuse" TCP socket count from /proc/net/sockstat;
	// EphemeralPortLow/High is net.ipv4.ip_local_port_range (0 = unreadable).
	TCPInUse          int             `json:"tcp_inuse,omitempty"`
	EphemeralPortLow  int             `json:"ephemeral_port_low,omitempty"`
	EphemeralPortHigh int             `json:"ephemeral_port_high,omitempty"`
	Status            string          `json:"status"`
	StatusReason      string          `json:"status_reason"`
	Bonds             []BondInterface `json:"bonds,omitempty"`
	SteamOSWifi       *SteamOSWifi    `json:"steamos_wifi,omitempty"` // SteamOS-only Wi-Fi + Remote Play profile (Spec 20 + 22B)
}
