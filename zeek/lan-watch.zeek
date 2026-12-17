##! ids-pi: the local network's own control traffic, for ids-analyze's LAN checks. Writes lan.log:
##!   arp_req / arp_rep: every ARP request and reply: who claims which address (SPA + SHA), who asks for which (TPA);
##!   arp_bad: ARP that Zeek won't read as a request or reply (a sender MAC that differs from the frame's, as some
##!            spoofing tools send);
##!   dhcp: DHCP server messages (OFFER, ACK, NAK): which server answered, from which MAC;
##!   ra: IPv6 router advertisements;
##!   na: IPv6 neighbor advertisements that override (a claim to an address);
##!   ssdp: the software a device names in its UPnP discovery messages (the SERVER line of an SSDP NOTIFY or search
##!         reply), at most once an hour per device and banner: ids-analyze matches it against the vulnerabilities
##!         attackers are known to use. Multicast, so the mirror carries it from every VLAN.
##! At most per_minute records a minute per sender MAC on each worker, so a flood can't fill the disk; that is still
##! far more than any check needs. Nothing is decided here: ids-analyze learns this network's gateway, DHCP servers
##! and routers and reports what doesn't fit. The checks follow NetSentinel 1.20's lan_threats.py (same author, MIT).
##! The mirror carries broadcasts and multicasts (ARP requests, gratuitous ARP, DHCP, router adverts) from every VLAN
##! on the trunk, and unicast to or from the router, so these see more than the IP checks inside one switch.

module LanWatch;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		kind: string &log;
		## The sender's MAC as the message states it (ARP: the sender hardware address).
		mac: string &log &optional;
		## The Ethernet source.
		eth: string &log &optional;
		## ARP: the sender protocol address. Others: the packet's source.
		ip: addr &log &optional;
		## ARP: the address asked about or answered for. NA: the address claimed. DHCP: the server identifier.
		target: addr &log &optional;
		vlan: count &log &optional;
		## DHCP: the message type. RA: router lifetime and flags. arp_bad: Zeek's reason. ssdp: the SERVER line.
		detail: string &log &optional;
	};

	const per_minute = 120 &redef;
}

global sent: table[string] of count &create_expire=1min &default=0;
global ssdp_seen: set[string] &create_expire=1hr;

redef udp_content_ports += { 1900/udp };

event zeek_init() &priority=5
	{
	Log::create_stream(LanWatch::LOG, [$columns=Info, $path="lan"]);
	}

function record_for(kind: string): Info
	{
	local i = Info($ts=network_time(), $kind=kind);
	local h = get_current_packet_header();
	if ( h$l2?$src )
		i$eth = h$l2$src;
	if ( h$l2?$vlan )
		i$vlan = h$l2$vlan;
	return i;
	}

function allowed(who: string): bool
	{
	sent[who] += 1;
	return sent[who] <= per_minute;
	}

function arp(kind: string, SPA: addr, SHA: string, TPA: addr, why: string)
	{
	if ( SPA == 0.0.0.0 )
		return;  # RFC 5227 address probes: no claim, and no one asking
	if ( ! allowed(SHA) )
		return;
	local i = record_for(kind);
	i$mac = SHA;
	i$ip = SPA;
	i$target = TPA;
	if ( why != "" )
		i$detail = why;
	Log::write(LanWatch::LOG, i);
	}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	arp("arp_req", SPA, SHA, TPA, "");
	}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	arp("arp_rep", SPA, SHA, TPA, "");
	}

event bad_arp(SPA: addr, SHA: string, TPA: addr, THA: string, explanation: string)
	{
	arp("arp_bad", SPA, SHA, TPA, explanation);
	}

event dhcp_message(c: connection, is_orig: bool, msg: DHCP::Msg, options: DHCP::Options)
	{
	if ( msg$m_type != 2 && msg$m_type != 5 && msg$m_type != 6 )
		return;  # only OFFER, ACK and NAK: a server talking
	local i = record_for("dhcp");
	if ( ! i?$eth || ! allowed(i$eth) )
		return;
	i$mac = i$eth;
	local h = get_current_packet_header();
	if ( h?$ip )
		i$ip = h$ip$src;
	if ( options?$serv_addr )
		i$target = options$serv_addr;
	i$detail = msg$m_type in DHCP::message_types ? DHCP::message_types[msg$m_type] : fmt("type %d", msg$m_type);
	Log::write(LanWatch::LOG, i);
	}

event icmp_router_advertisement(c: connection, info: icmp_info, cur_hop_limit: count, managed: bool, other: bool,
                                home_agent: bool, pref: count, proxy: bool, rsv: count, router_lifetime: interval,
                                reachable_time: interval, retrans_timer: interval, options: icmp6_nd_options)
	{
	local i = record_for("ra");
	if ( ! i?$eth || ! allowed(i$eth) )
		return;
	i$mac = i$eth;
	i$ip = c$id$orig_h;
	i$detail = fmt("lifetime %.0fs%s%s", interval_to_double(router_lifetime), managed ? " managed" : "",
	               other ? " other" : "");
	Log::write(LanWatch::LOG, i);
	}

event icmp_neighbor_advertisement(c: connection, info: icmp_info, router: bool, solicited: bool, override: bool,
                                  tgt: addr, options: icmp6_nd_options)
	{
	if ( ! override )
		return;  # hosts only replace an entry they have on an override
	local i = record_for("na");
	if ( ! i?$eth || ! allowed(i$eth) )
		return;
	i$mac = i$eth;
	i$ip = c$id$orig_h;
	i$target = tgt;
	i$detail = router ? "router" : "";
	Log::write(LanWatch::LOG, i);
	}

event udp_contents(u: connection, is_orig: bool, contents: string)
	{
	if ( u$id$resp_p != 1900/udp && u$id$orig_p != 1900/udp )
		return;
	local lines = split_string(sub_bytes(contents, 1, 2048), /\r?\n/);
	for ( n in lines )
		{
		if ( /^[sS][eE][rR][vV][eE][rR][ \t]*:/ !in lines[n] )
			next;
		local banner = strip(sub(lines[n], /^[^:]*:/, ""));
		if ( |banner| == 0 )
			return;
		banner = sub_bytes(banner, 1, 160);
		local i = record_for("ssdp");
		if ( ! i?$eth )
			return;
		local key = cat(i$eth, "|", banner);
		if ( key in ssdp_seen || ! allowed(i$eth) )
			return;
		add ssdp_seen[key];
		i$mac = i$eth;
		local h = get_current_packet_header();
		if ( h?$ip )
			i$ip = h$ip$src;
		i$detail = banner;
		Log::write(LanWatch::LOG, i);
		return;
		}
	}
