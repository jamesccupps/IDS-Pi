##! ids-pi: malicious-domain matching by suffix.
##! bad-domains.txt (hagezi's Threat Intelligence Feed, refreshed by ids-intel-update) lists domains whose every
##! subdomain counts too. Zeek's intel framework matches exact names only, so this checks each DNS query and TLS
##! server name, and every parent of it, against the list and raises a notice.

module DomainIntel;

export {
	redef enum Notice::Type += {
		## A device looked up, or opened TLS to, a name on the malicious-domain list.
		Malicious_Domain,
	};
	const list_file = "/opt/zeek/share/zeek/site/intel/bad-domains.txt" &redef;
}

type Idx: record {
	domain: string;
};

global bad: set[string] = set();

event zeek_init()
	{
	# Only where packets are seen: the workers (or a standalone Zeek). The manager, logger and proxy don't need
	# the 125,000-name table; notices raised on a worker go to the manager by themselves.
	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::WORKER )
		return;
	Input::add_table([$source=list_file, $name="ids_bad_domains", $idx=Idx, $destination=bad,
	                  $mode=Input::REREAD]);
	}

event Input::end_of_data(name: string, source: string)
	{
	if ( name == "ids_bad_domains" )  # in reporter.log at each (re)load: proof every worker has the list
		Reporter::info(fmt("DomainIntel: %d names loaded", |bad|));
	}

function listed(name: string): string
	{
	local parts = split_string(to_lower(name), /\./);
	local n = |parts|;
	local i = 0;
	while ( i + 1 < n )
		{
		local suffix = join_string_vec(parts[i:], ".");
		if ( suffix in bad )
			return suffix;
		++i;
		}
	return "";
	}

function check(c: connection, name: string, where: string)
	{
	if ( |bad| == 0 || name == "" )
		return;
	local hit = listed(name);
	if ( hit == "" )
		return;
	NOTICE([$note=Malicious_Domain, $conn=c,
	        $msg=fmt("%s %s, on the malicious-domain list (as %s)", where, name, hit),
	        $sub=hit, $identifier=cat(c$id$orig_h, to_lower(name)), $suppress_for=1hr]);  # each name once an hour per device
	}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	check(c, query, "DNS lookup of");
	}

event ssl_extension_server_name(c: connection, is_client: bool, names: string_vec)
	{
	if ( is_client && |names| > 0 )
		check(c, names[0], "TLS connection to");
	}
