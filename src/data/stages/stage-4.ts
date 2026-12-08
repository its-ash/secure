import type { Technique } from "@/types/curriculum";

export const stage4Techniques: Technique[] = [
  {
    id: 56,
    slug: "56-ad-graph-attack-path-analysis",
    stageId: 4,
    title: "Active Directory Graph Attack-Path Analysis (BloodHound)",
    type: "Both",
    difficulty: "Intermediate",
    summary:
      "Collecting AD sessions, ACLs (GenericAll, WriteDACL), trusts, and group nesting via SharpHound to visualize shortest paths from standard users to Domain Admins, and re-auditing after severing edges.",
    mentalModel:
      "Active Directory permissions accumulate across nested groups, delegated OUs, and object ACLs until administrators can no longer reason about effective privileges through flat lists. Modeling the directory as a directed graph turns objects into nodes and permissions, sessions, and trusts into traversable edges. Defense shifts from fixing isolated accounts to severing high-centrality choke points that collapse thousands of transitive paths to Tier 0.",
    standards: [
      "MITRE ATT&CK: Discovery & Privilege Escalation",
      "MITRE D3FEND: Model & Harden",
      "CWE-269: Improper Privilege Management",
    ],
    subtopics: [
      {
        title: "Graph Collection Mechanics",
        explanation:
          "Enumerates LDAP/ADSI ACLs, group memberships, GPO links, and trusts alongside RPC/SMB session data to map effective reachability across the forest.",
        keyMechanism:
          "Combines static directory structure with live session edges to expose transitive paths invisible in flat AD consoles.",
      },
      {
        title: "ACL and Delegation Edge Semantics",
        explanation:
          "Tracks write edges such as GenericAll, WriteDACL, WriteOwner, AddMember, and ForceChangePassword that convert non-admin accounts into escalation hops.",
        keyMechanism:
          "Any principal with write control over an object's DACL or membership can grant itself downstream permissions without holding Domain Admin.",
      },
      {
        title: "Choke-Point Cypher Prioritization",
        explanation:
          "Uses OpenCypher queries in BloodHound Community Edition to rank shared intermediate nodes and edges by how many paths to Tier 0 they unlock.",
        keyMechanism:
          "Removing one high-betweenness edge eliminates hundreds of downstream attack paths simultaneously.",
      },
      {
        title: "Continuous Graph Diffing",
        explanation:
          "Compares scheduled directory snapshots against a hardened baseline to catch newly introduced Tier 0 logon sessions, GPO links, or ACL drift.",
        keyMechanism:
          "Automated diffing prevents new administrative shortcuts from silently reopening severed paths.",
      },
    ],
    practicalExample: {
      title: "Locating and Severing a Transitive WriteDACL Choke Point",
      scenario:
        "A helpdesk group holds WriteDACL on an operations group nested inside Domain Admins through a legacy migration, hidden from standard directory views.",
      vulnerableOrAttack: {
        language: "sql",
        filename: "bloodhound-chokepoints.cypher",
        code: `// Read-only BloodHound OpenCypher audit query
MATCH p = shortestPath(
  (u:User)-[:MemberOf|GenericAll|WriteDACL|WriteOwner|AddMember*1..6]->(t:Group)
)
WHERE t.name STARTS WITH 'DOMAIN ADMINS@'
  AND NOT u:Tag_Tier_Zero
RETURN p
LIMIT 25;`,
        annotation:
          "Traverses multi-hop membership and ACL write edges from non-Tier-0 users to Domain Admins to reveal hidden escalation choke points.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Remove-AdAclChokePoint.ps1",
        code: `Import-Module ActiveDirectory

$targetGroup = Get-ADGroup -Identity "IT-Operations-Tier0"
$aclPath = "AD:$($targetGroup.DistinguishedName)"
$acl = Get-Acl -Path $aclPath

$badSid = (Get-ADGroup -Identity "Helpdesk-Tier2").SID
$rulesToRemove = $acl.Access | Where-Object {
  -not $_.IsInherited -and
  $_.ActiveDirectoryRights -match "WriteDacl|GenericAll|WriteOwner" -and
  $(try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $badSid } catch { $false })
}

foreach ($rule in $rulesToRemove) {
  [void]$acl.RemoveAccessRule($rule)
}
Set-Acl -Path $aclPath -AclObject $acl
Get-Acl -Path $aclPath | Select-Object -ExpandProperty Access | Where-Object { $_.IdentityReference -match "Helpdesk" }`,
        annotation:
          "Removes explicit (non-inherited) WriteDACL/GenericAll ACEs for the Tier 2 helpdesk group on the Tier 0 target group while safely handling unresolvable SIDs.",
      },
      walkthrough: [
        "Run the OpenCypher query against BloodHound CE to surface shortest paths from non-Tier-0 principals to Domain Admins.",
        "Identify the shared bottleneck edge (`Helpdesk-Tier2` holding `WriteDACL` on `IT-Operations-Tier0`) and check whether the ACE is explicit or inherited from a parent OU.",
        "Remove the non-inherited excessive ACE with `Set-Acl` (or fix parent OU delegation if inherited) without disrupting legitimate Tier 0 administration.",
        "Re-collect directory ACLs and run a baseline graph diff to verify the escalation path returns zero hops.",
      ],
    },
    caveats: [
      {
        title: "Point-in-Time Session Blind Spots",
        detail:
          "Session collection captures only active logons during the sweep; off-hours scans miss daytime Tier 0 logins on lower-tier hosts.",
      },
      {
        title: "Restricted Session Enumeration on Modern Windows",
        detail:
          "Hardened Windows 11 and Server 2022+ hosts block unprivileged NetSessionEnum queries, causing sparse session graphs unless correlated with EDR telemetry.",
      },
      {
        title: "Hybrid Cloud Identity Blind Spots",
        detail:
          "On-premises AD collectors stop at directory sync boundaries unless Entra ID / AzureHound data is ingested into the same graph.",
      },
    ],
    edgeCases: [
      {
        title: "Hidden RBCD and Shadow Credentials Edges",
        scenario:
          "A principal holding write rights on msDS-AllowedToActOnBehalfOfOtherIdentity or msDS-KeyCredentialLink creates a direct impersonation edge without touching group memberships.",
        mitigation:
          "Explicitly query AddAllowedToAct and AddKeyCredentialLink edges in BloodHound CE and lock those attributes to Tier 0 principals.",
      },
      {
        title: "GPO Link and Delegation Inheritance",
        scenario:
          "Granting regional admins edit rights on a GPO linked to a privileged OU creates an indirect code-execution path to every host in that OU.",
        mitigation:
          "Include GPLink and GPO write edges in Tier 0 reachability audits and restrict all Tier 0/1 GPO ACLs to Tier 0 admins.",
      },
      {
        title: "AdminSDHolder SDProp Resets",
        scenario:
          "Manual ACL edits on protected accounts revert every 60 minutes via AdminSDHolder, either restoring bad delegations or masking transient misconfigurations.",
        mitigation:
          "Audit AdminSDHolder ACLs directly and verify adminCount consistency across all privileged groups.",
      },
    ],
    detection: [
      {
        source: "Directory Services & LDAP Audit Telemetry",
        signal:
          "Anomalous bulk LDAP searches querying `nTSecurityDescriptor`, group nesting, and trust attributes across the domain from a non-admin workstation within a short window.",
      },
      {
        source: "Server RPC / SMB Session Telemetry",
        signal:
          "Rapid sequential remote session or local-group enumeration bursts targeting many domain-joined hosts from a single non-management endpoint.",
      },
      {
        source: "Scheduled AD Graph Posture Pipeline",
        signal:
          "Automated BloodHound CE or PingCastle diff alert whenever a new `WriteDACL`, `GenericAll`, `WriteOwner`, or `GPLink` edge reaches a Tier 0 node.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Load the BloodHound Community Edition sample dataset, query shortest ACL paths to Domain Admins, and validate remediation in a local AD lab.",
      tools: [
        "BloodHound Community Edition",
        "SharpHound",
        "BloodHound.py",
        "PowerShell AD Module",
      ],
      verificationSteps: [
        "Run shortest-path Cypher queries filtering for `WriteDACL`, `GenericAll`, and `AddKeyCredentialLink` edges in the local lab graph.",
        "Inspect the target group's `Get-Acl` output to confirm whether the risky ACE is explicit or inherited before remediation.",
        "Sever the identified ACL edge via PowerShell `Set-Acl` in the isolated lab domain.",
        "Re-ingest AD ACL data and confirm the previously discovered Tier 0 path returns zero results after an SDProp cycle.",
      ],
    },
    relatedIds: [57, 59, 60, 61],
  },
  {
    id: 57,
    slug: "57-kerberos-exploitation",
    stageId: 4,
    title:
      "Kerberos Exploitation (Kerberoasting, AS-REP Roasting, Pass-the-Ticket, Golden/Silver/Diamond Tickets, Shadow Credentials)",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Requesting service tickets for SPN accounts to crack offline, injecting stolen memory tickets, forging KRBTGT tickets for domain-wide persistence, or abusing msDS-KeyCredentialLink to impersonate accounts.",
    mentalModel:
      "Kerberos separates initial authentication from service ticket issuance using symmetric keys derived from account passwords and validates TGTs statelessly via cryptographic possession. Whenever a service ticket uses a weak human password, an encryption downgrade permits RC4, or krbtgt secrets leak, stateless validation turns into offline cracking or arbitrary PAC impersonation.",
    standards: [
      "MITRE ATT&CK: Credential Access & Persistence",
      "RFC 4120: Kerberos Network Authentication Service (V5)",
      "CWE-522: Insufficiently Protected Credentials",
    ],
    subtopics: [
      {
        title: "Offline Ticket Roasting (Kerberoasting & AS-REP)",
        explanation:
          "Any authenticated user can request TGS tickets for accounts carrying a ServicePrincipalName, or AS-REP payloads for accounts with pre-authentication disabled, exposing password-derived ciphertexts offline.",
        keyMechanism:
          "Service tickets are encrypted with the target account's secret key, making weak human passwords vulnerable to offline brute force.",
      },
      {
        title: "Pass-the-Ticket and Delegation Abuse",
        explanation:
          "Extracting cached TGTs or TGSs from memory, or abusing Unconstrained, Constrained (S4U2Self/S4U2Proxy), and RBCD delegation, grants impersonation without cleartext passwords.",
        keyMechanism:
          "Delegation trusts allow designated services to request tickets on behalf of arbitrary users when unconstrained or mis-scoped.",
      },
      {
        title: "Golden, Silver, and Diamond Tickets",
        explanation:
          "Possessing krbtgt keys enables offline TGT minting (Golden) or modifying a legitimate KDC-issued TGT PAC (Diamond), while service keys allow service-specific TGS forgery (Silver).",
        keyMechanism:
          "KDCs trust any ticket encrypted and checksummed with the valid krbtgt or service account secret.",
      },
      {
        title: "Shadow Credentials via PKINIT",
        explanation:
          "Write access to msDS-KeyCredentialLink lets an attacker register an asymmetric public key for PKINIT certificate authentication without changing the victim's password.",
        keyMechanism:
          "The KDC accepts Key Trust PKINIT assertions signed by any public key registered on the target's msDS-KeyCredentialLink attribute.",
      },
    ],
    practicalExample: {
      title: "Auditing Vulnerable User SPNs vs. Deploying AES-256 gMSAs",
      scenario:
        "A legacy SQL service runs under a standard user account with a static password and RC4 support, exposing its service tickets to offline cracking.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "audit-weak-spn-accounts.ps1",
        code: `# Benign audit identifying Kerberoastable and AS-REP-roastable user accounts
Get-ADUser -Filter { ServicePrincipalName -like "*" -and Enabled -eq $true } \`
  -Properties ServicePrincipalName, msDS-SupportedEncryptionTypes, PasswordLastSet |
  Where-Object { $_.SamAccountName -ne "krbtgt" } |
  Select-Object SamAccountName, PasswordLastSet, msDS-SupportedEncryptionTypes,
    @{ Name = "AesOnly"; Expression = {
      $enc = [int]($_."msDS-SupportedEncryptionTypes")
      ($enc -band 0x18) -ne 0 -and ($enc -band 0x4) -eq 0
    } }

Get-ADUser -Filter { DoesNotRequirePreAuth -eq $true -and Enabled -eq $true } |
  Select-Object SamAccountName, DistinguishedName`,
        annotation:
          "Identifies human-managed SPN accounts lacking AES-only enforcement (including unset/0 values that fall back to RC4) and accounts with Kerberos pre-authentication disabled.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Deploy-HardenedGmsa.ps1",
        code: `# Provision a 240-char auto-rotated gMSA restricted to AES-256
New-ADServiceAccount -Name "gmsa-sql-prod" \`
  -DNSHostName "sql01.corp.example" \`
  -PrincipalsAllowedToRetrieveManagedPassword "SQL01$" \`
  -KerberosEncryptionType AES256 \`
  -ManagedPasswordIntervalInDays 30

# Enforce pre-authentication and AES128|AES256 (0x18 = 24) on remaining user service accounts
Set-ADAccountControl -Identity "svc-legacy-api" -DoesNotRequirePreAuth $false
Set-ADUser -Identity "svc-legacy-api" -Replace @{ "msDS-SupportedEncryptionTypes" = 24 }`,
        annotation:
          "Replaces crackable user SPN passwords with a 240-character AES256-only Group Managed Service Account and enforces AES-only Kerberos (`0x18`) plus pre-authentication on legacy service users.",
      },
      walkthrough: [
        "Audit AD for enabled user accounts holding SPNs, null/RC4 encryption masks, or disabled Kerberos pre-authentication.",
        "Verify a KDS Root Key exists in the forest and create a gMSA restricted to `AES256` and scoped strictly to authorized host computer accounts.",
        "Migrate service logon identities to the gMSA, remove legacy user SPNs, and set `msDS-SupportedEncryptionTypes` to `24` (`0x18`) on remaining service users.",
        "Disable RC4 domain-wide via Group Policy and lock down `servicePrincipalName` and `msDS-KeyCredentialLink` write ACLs.",
      ],
    },
    caveats: [
      {
        title: "Double krbtgt Rotation Required",
        detail:
          "Rotating krbtgt once retains the previous key in history for decryption; full invalidation requires two rotations spaced past max TGT lifetime.",
      },
      {
        title: "Diamond Tickets Preserve AS-REQ Telemetry",
        detail:
          "Because Diamond Tickets modify a legitimately issued TGT, detections relying solely on missing AS-REQ events fail to catch them.",
      },
      {
        title: "gMSA KDS Root Key Delay and Over-Scoped Retrieval",
        detail:
          "Creating a forest KDS Root Key requires a 10-hour replication window before gMSAs become usable, and granting broad groups `PrincipalsAllowedToRetrieveManagedPassword` collapses host isolation.",
      },
    ],
    edgeCases: [
      {
        title: "Kerberoasting AES vs. RC4 Downgrade",
        scenario:
          "Even if an account supports AES, leaving RC4 enabled at the domain or account level lets requesters negotiate RC4 (etype 23) tickets that crack far faster on GPUs.",
        mitigation:
          "Set msDS-SupportedEncryptionTypes to AES128/AES256 only (0x18) on accounts and disable RC4_HMAC_MD5 via Group Policy.",
      },
      {
        title: "Targeted Kerberoasting via WriteSPN",
        scenario:
          "A principal holding GenericWrite or WriteProperty on a standard user can temporarily attach a dummy SPN, request a TGS, and clear the attribute.",
        mitigation:
          "Lock down directory write ACLs on user objects and alert on unexpected servicePrincipalName modifications.",
      },
      {
        title: "Shadow Credentials Against Non-Protected Accounts",
        scenario:
          "Write access to msDS-KeyCredentialLink allows PKINIT impersonation without triggering password-change monitoring.",
        mitigation:
          "Audit msDS-KeyCredentialLink write ACLs and monitor directory changes to KeyCredentialLink attributes on sensitive accounts.",
      },
    ],
    detection: [
      {
        source: "Kerberos KDC Authentication Telemetry",
        signal:
          "Burst of TGS requests for multiple distinct service SPNs from a single user account, especially when negotiating RC4 encryption (`etype 0x17`) instead of AES.",
      },
      {
        source: "Directory Service Attribute Change Logs",
        signal:
          "Unexpected writes to `servicePrincipalName` on standard user objects or additions to `msDS-KeyCredentialLink` outside approved provisioning pipelines.",
      },
      {
        source: "KDC & Identity Threat Detection (ITDR)",
        signal:
          "TGT anomalies such as abnormal ticket lifetimes, PAC group-claim mismatches against directory state, or PKINIT logins from non-certificate-enrolled users.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit an isolated lab AD domain for SPN user accounts and pre-auth exemptions, migrate a test service to an AES256 gMSA, and verify RC4 rejection.",
      tools: [
        "PowerShell AD Module",
        "BloodHound CE",
        "PingCastle",
        "Wireshark (Kerberos dissector)",
      ],
      verificationSteps: [
        "Run the audit script in the lab domain and confirm zero enabled user accounts (other than `krbtgt`) retain weak SPNs or `DoesNotRequirePreAuth`.",
        "Verify the gMSA reports `KerberosEncryptionType AES256` and only the authorized host retrieves its managed password.",
        "Confirm remaining service users report `msDS-SupportedEncryptionTypes` equal to `24` (`AES128`/`AES256` only).",
        "Capture a TGS-REQ/TGS-REP exchange in Wireshark and confirm `etype 18` (`AES256-CTS-HMAC-SHA1-96`) is negotiated.",
      ],
    },
    relatedIds: [56, 58, 60, 61],
  },
  {
    id: 58,
    slug: "58-credential-harvesting-ntlm-relay",
    stageId: 4,
    title: "Credential Harvesting, NTLM Relay & Authentication Coercion",
    type: "Offensive",
    difficulty: "Advanced",
    summary:
      "Capturing NetNTLMv2 hashes via LLMNR/NBT-NS poisoning and .scf files, coercing domain controllers via PetitPotam/Print Spooler, dumping LSASS, performing Pass-the-Hash, or replicating hashes via DCSync.",
    mentalModel:
      "Legacy Windows name resolution and NTLM lack mutual server authentication and channel binding by default. When an endpoint falls back to broadcast name resolution or a coerced RPC service initiates outbound authentication, an intermediary can capture or relay that challenge-response across protocols into any service that fails to verify message signatures or TLS channel bindings.",
    standards: [
      "MITRE ATT&CK: Credential Access & Lateral Movement",
      "MITRE D3FEND: Harden & Isolate",
      "CWE-287: Improper Authentication",
    ],
    subtopics: [
      {
        title: "Broadcast Name-Resolution Poisoning",
        explanation:
          "LLMNR, NBT-NS, and mDNS answer unresolved hostname lookups over local multicast/broadcast, exposing NetNTLMv2 challenge-responses.",
        keyMechanism:
          "Clients automatically submit NTLM credentials to whichever responder answers a local broadcast query first.",
      },
      {
        title: "RPC Authentication Coercion",
        explanation:
          "Unrestricted RPC interfaces such as MS-EFSRPC, Print Spooler, and FSRVP can be triggered remotely to make servers initiate outbound SMB or HTTP authentication.",
        keyMechanism:
          "Server-initiated outbound connections carry the machine account's NTLM credentials toward an attacker-specified UNC or HTTP target.",
      },
      {
        title: "Cross-Protocol NTLM Relay",
        explanation:
          "Captured NTLM negotiation messages are relayed in real time to LDAP, SMB, or HTTP services lacking signing or Extended Protection for Authentication (EPA).",
        keyMechanism:
          "Without cryptographic signing or TLS channel binding, target services cannot detect that an intermediary forwarded the authentication handshake.",
      },
      {
        title: "LSASS Extraction & Directory Replication",
        explanation:
          "Reading unprotected LSASS memory yields reusable NTLM hashes (Pass-the-Hash), while DS-Replication-Get-Changes-All permissions allow DCSync hash replication.",
        keyMechanism:
          "NTLM relies solely on the NT hash as proof of identity, removing the need to recover the original cleartext password.",
      },
    ],
    practicalExample: {
      title: "Auditing Relay Exposure vs. Enforcing Signing and EPA",
      scenario:
        "A domain leaves LLMNR active, SMB signing optional on member servers, LDAP signing unconfigured, and Print Spooler running on Domain Controllers.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "audit-ntlm-relay-exposure.ps1",
        code: `# Audit local signing, LLMNR, outbound NTLM policy, and DC Print Spooler posture
$smbServer = Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSMB1Protocol
$smbClient = Get-SmbClientConfiguration | Select-Object RequireSecuritySignature
$llmnr = Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" -ErrorAction SilentlyContinue
$ldap = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters" -ErrorAction SilentlyContinue
$msv = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0" -ErrorAction SilentlyContinue
$spooler = Get-Service -Name "Spooler"

[PSCustomObject]@{
  SmbServerSigning   = $smbServer.RequireSecuritySignature
  SmbClientSigning   = $smbClient.RequireSecuritySignature
  Smb1Enabled        = $smbServer.EnableSMB1Protocol
  LlmnrDisabled      = ($llmnr.EnableMulticast -eq 0)
  LdapSigning        = $ldap.LDAPServerIntegrity
  LdapChannelBinding = $ldap.LdapEnforceChannelBinding
  OutboundNtlmPolicy = $msv.RestrictSendingNTLMTraffic
  SpoolerStatus      = $spooler.Status
}`,
        annotation:
          "Inspects the core protocol controls whose absence enables LLMNR capture, SMB/LDAP NTLM relay, and DC authentication coercion.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Harden-NtlmRelaySurface.ps1",
        code: `# Disable LLMNR and enforce both SMB server and client signing
New-Item -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" -Name "EnableMulticast" -Type DWord -Value 0
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -EnableSMB1Protocol $false -Force
Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force

# Enforce LDAP signing (2), Channel Binding / EPA (2), and Deny All outbound NTLM (2) on Domain Controllers
$ntdsPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters"
Set-ItemProperty -Path $ntdsPath -Name "LDAPServerIntegrity" -Type DWord -Value 2
Set-ItemProperty -Path $ntdsPath -Name "LdapEnforceChannelBinding" -Type DWord -Value 2
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0" -Name "RestrictSendingNTLMTraffic" -Type DWord -Value 2

# Disable Print Spooler on Domain Controllers to remove spooler coercion surface
Stop-Service -Name "Spooler" -Force
Set-Service -Name "Spooler" -StartupType Disabled`,
        annotation:
          "Disables LLMNR and SMBv1, requires SMB server/client signing and LDAP signing with strict EPA, blocks outbound NTLM on Domain Controllers, and disables DC Print Spooler.",
      },
      walkthrough: [
        "Run the baseline posture script across Domain Controllers and member servers to locate missing signing, EPA, outbound NTLM restrictions, or active LLMNR.",
        "Enable NTLM audit logging first to inventory legacy dependencies before flipping signing and outbound NTLM controls to enforce.",
        "Deploy GPOs disabling LLMNR/NBT-NS and mandating SMB server/client signing plus LDAP integrity and channel binding.",
        "Disable Print Spooler and set `RestrictSendingNTLMTraffic=2` on Domain Controllers so coerced RPC connections cannot authenticate via NTLM.",
      ],
    },
    caveats: [
      {
        title: "Cross-Protocol Relay Asymmetry",
        detail:
          "Enforcing SMB signing alone still permits SMB-to-LDAP or SMB-to-HTTP relays unless LDAP signing, LDAPS EPA, and IIS EPA are enforced together.",
      },
      {
        title: "Hidden DCSync Replication Rights",
        detail:
          "Sync appliances, backup tools, or stale delegation ACEs frequently retain DS-Replication-Get-Changes-All outside Domain Admins.",
      },
      {
        title: "Legacy NAS and Appliance Breakage Without Audit Phase",
        detail:
          "Enforcing SMB signing or blocking outbound NTLM without prior NTLM audit collection can break older printers, Linux CIFS mounts, and third-party appliances.",
      },
    ],
    edgeCases: [
      {
        title: "WebClient (WebDAV) HTTP Coercion",
        scenario:
          "Stopping SMB signing issues leaves endpoints with the WebClient service active vulnerable to HTTP-based coercion over port 80/443 against non-EPA HTTP targets.",
        mitigation:
          "Keep WebClient disabled on servers and workstations unless required, and enforce EPA on every internal IIS and AD CS web endpoint.",
      },
      {
        title: "IPv6 Rogue DNS Takeover",
        scenario:
          "Even with LLMNR and NBT-NS disabled, dual-stack Windows hosts issue IPv6 router/DHCPv6 queries that rogue responders can answer to intercept DNS and WPAD.",
        mitigation:
          "Deploy RA Guard and DHCPv6 Guard on access switches or disable unmanaged IPv6 auto-configuration.",
      },
      {
        title: "Non-Spooler Coercion Channels",
        scenario:
          "Disabling Print Spooler leaves EFSRPC and other RPC interfaces capable of coercing DC outbound connections.",
        mitigation:
          "Set 'Restrict NTLM: Outgoing NTLM traffic to remote servers' to Deny All on Domain Controllers so coerced connections fail immediately.",
      },
    ],
    detection: [
      {
        source: "Network IDS / Packet Telemetry",
        signal:
          "Unsolicited LLMNR, NBT-NS, or rogue IPv6 router/DHCPv6 replies from non-infrastructure hosts, or unexpected outbound SMB/HTTP traffic initiated by a Domain Controller.",
      },
      {
        source: "Directory Replication & NTLM Audit Logs",
        signal:
          "Directory replication requests (`DS-Replication-Get-Changes-All`) from non-DC hosts or blocked outbound NTLM attempts originating from Tier 0 servers.",
      },
      {
        source: "Endpoint Detection & Response (EDR)",
        signal:
          "Unauthorized process handles requesting memory-read permissions on `lsass.exe` or suspicious remote RPC calls against EFS/Spooler pipes.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit an isolated AD lab with PingCastle, apply SMB/LDAP signing + EPA + LLMNR disablement GPOs, and verify enforcement.",
      tools: [
        "PingCastle",
        "PowerShell GroupPolicy / SmbShare",
        "Wireshark",
        "HardeningKitty",
      ],
      verificationSteps: [
        "Verify `RequireSecuritySignature` is `True` on both SMB server and SMB client configs across all lab hosts.",
        "Confirm `LDAPServerIntegrity=2` and `LdapEnforceChannelBinding=2` on all lab Domain Controllers.",
        "Confirm `RestrictSendingNTLMTraffic=2` and `Spooler` status is `Disabled` on lab Domain Controllers.",
        "Verify zero LLMNR multicast packets appear during unresolved hostname lookups in Wireshark.",
      ],
    },
    relatedIds: [49, 56, 59, 61],
  },
  {
    id: 59,
    slug: "59-ad-cs-auditing-esc1-hardening",
    stageId: 4,
    title: "AD CS Auditing & ESC1 Hardening",
    type: "Both",
    difficulty: "Advanced",
    summary:
      "Enumerating vulnerable Active Directory Certificate Services templates (with Certipy or PSPKIAudit) that allow enrollee-supplied SANs for instant impersonation, then restricting enrollment, requiring manager approval, and enabling CA auditing.",
    mentalModel:
      "AD CS extends Kerberos trust to X.509 certificates: any template granting Client Authentication EKU to low-privilege users while letting the requester supply an arbitrary Subject Alternative Name effectively turns the Enterprise CA into an unrestricted impersonation oracle. Hardening requires securing both the template flags in AD and the CA/IIS enrollment endpoints.",
    standards: [
      "MITRE ATT&CK: Privilege Escalation & Defense Evasion",
      "MITRE D3FEND: Harden",
      "CWE-295: Improper Certificate Validation",
    ],
    subtopics: [
      {
        title: "Template Flag Misconfigurations (ESC1-ESC4)",
        explanation:
          "Templates combining CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, Client Authentication EKUs, broad enrollment rights, and no manager approval allow impersonating any Domain Admin.",
        keyMechanism:
          "The CA signs whatever UPN or SID the requester places in the CSR SAN extension without verifying ownership.",
      },
      {
        title: "CA and Web Enrollment Exposure (ESC6-ESC8)",
        explanation:
          "CA-level EDITF_ATTRIBUTESUBJECTALTNAME2 settings or HTTP Web Enrollment (/certsrv) without HTTPS + EPA expose the CA to SAN injection and NTLM relay.",
        keyMechanism:
          "Global CA flags and unauthenticated HTTP endpoints override safe template defaults.",
      },
      {
        title: "Strong Certificate Binding (KB5014754)",
        explanation:
          "Strong certificate mapping binds issued certificates to the user's immutable SID via szOID_NTDS_CA_SECURITY_EXT rather than mutable UPN strings.",
        keyMechanism:
          "Prevents impersonation via temporary UPN swaps on accounts lacking strong SID extensions.",
      },
      {
        title: "Template Lockdown and CA Auditing",
        explanation:
          "Removes enrollee-supplied SAN flags, requires CA manager approval, restricts template ACLs to Tier 0, and enables CA audit logging (AuditFilter=127).",
        keyMechanism:
          "Shifts identity assertions from untrusted client CSR fields to authoritative Active Directory attributes.",
      },
    ],
    practicalExample: {
      title: "Auditing ESC1 Templates and Hardening AD CS Enrollment",
      scenario:
        "An enterprise CA publishes a legacy authentication template allowing Domain Users to supply custom SANs without manager approval.",
      vulnerableOrAttack: {
        language: "json",
        filename: "vulnerable-esc1-template.json",
        code: `{
  "templateName": "LegacyUserAuth",
  "enabledOnCA": true,
  "msPKI-Certificate-Name-Flag": ["CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"],
  "extendedKeyUsage": ["Client Authentication (1.3.6.1.5.5.7.3.2)"],
  "enrollmentFlags": [],
  "managerApprovalRequired": false,
  "authorizedSignaturesRequired": 0,
  "enrollmentRights": ["CORP\\\\Domain Users"]
}`,
        annotation:
          "Audit snapshot showing the exact ESC1 combination: broad enrollment rights, Client Auth EKU, enrollee-supplied SAN, and zero approval gates.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Harden-AdcsCA.ps1",
        code: `# Disable dangerous CA-wide SAN attribute flag and enable full CA auditing
certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
certutil -setreg CA\\AuditFilter 127
Restart-Service certsvc

# Enforce Strong Certificate Mapping (2 = Full Enforcement) on Domain Controllers
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Kdc" \`
  -Name "StrongCertificateBindingEnforcement" -Type DWord -Value 2

# Clear CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) and require CA manager approval (0x2)
$base = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
$tmpl = Get-ADObject -SearchBase $base -Filter "Name -eq 'LegacyUserAuth'" \`
  -Properties "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag"
if ($tmpl) {
  $newNameFlag = [int]$tmpl."msPKI-Certificate-Name-Flag" -band (-bnot 0x1)
  $newEnrollFlag = [int]$tmpl."msPKI-Enrollment-Flag" -bor 0x2
  Set-ADObject -Identity $tmpl.DistinguishedName -Replace @{
    "msPKI-Certificate-Name-Flag" = $newNameFlag
    "msPKI-Enrollment-Flag"       = $newEnrollFlag
  }
}`,
        annotation:
          "Disables global CA SAN injection, enables full CA auditing, mandates Strong Certificate Binding on DCs, strips enrollee-supplied SAN, and enables CA manager approval on the template.",
      },
      walkthrough: [
        "Enumerate published templates, enrollment ACLs, and CA flags with Certipy or PSPKIAudit to spot ESC1 through ESC8 conditions.",
        "Remove `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x1`) and enable `CT_FLAG_PEND_ALL_REQUESTS` (`0x2`) on sensitive templates, or unpublish unused legacy templates.",
        "Disable `EDITF_ATTRIBUTESUBJECTALTNAME2`, enforce `StrongCertificateBindingEnforcement=2` on DCs, and require HTTPS + EPA on any active web enrollment endpoints.",
        "Enable `AuditFilter=127` on the CA, lock template write ACLs to Tier 0, and re-audit to confirm zero escalation paths remain.",
      ],
    },
    caveats: [
      {
        title: "Certificates Survive Password Resets",
        detail:
          "An issued authentication certificate remains valid until its expiration or explicit CRL revocation even after the target user resets their password.",
      },
      {
        title: "Compatibility Mode Allows Legacy Spoofing",
        detail:
          "Leaving StrongCertificateBindingEnforcement in compatibility mode (1) instead of full enforcement (2) preserves weak mapping risks for older certificates (KB5014754 defaulted to full enforcement in September 2025 updates).",
      },
      {
        title: "CRL/OCSP Revocation Caching Lag",
        detail:
          "Revoking a compromised certificate on the CA does not invalidate active Kerberos TGTs or cached CRL entries until relying parties refresh revocation lists.",
      },
    ],
    edgeCases: [
      {
        title: "ESC1 Hardened vs. ESC8 NTLM Relay to HTTP Web Enrollment",
        scenario:
          "Fixing every ESC1 template still leaves the CA vulnerable if IIS Web Enrollment (/certsrv) accepts NTLM over HTTP without Extended Protection for Authentication (EPA), allowing NTLM relay (ESC8) to enroll a Domain Controller certificate.",
        mitigation:
          "Remove legacy HTTP Web Enrollment if unused, or require HTTPS + EPA on /certsrv and block outbound NTLM from Domain Controllers.",
      },
      {
        title: "ESC4 Template ACL Takeover",
        scenario:
          "A locked-down template reverts to ESC1 if a lower-tier admin group holds WriteDacl or WriteProperty on the template object in AD.",
        mitigation:
          "Restrict write ACLs on CN=Certificate Templates and pKIEnrollmentService objects strictly to Tier 0 Enterprise and Domain Admins.",
      },
      {
        title: "ESC9/ESC10 Missing Security Extension",
        scenario:
          "Templates carrying CT_FLAG_NO_SECURITY_EXTENSION omit the SID extension, letting principals with GenericWrite on a target's UPN impersonate them.",
        mitigation:
          "Disallow CT_FLAG_NO_SECURITY_EXTENSION on authentication templates and enforce StrongCertificateBindingEnforcement=2.",
      },
    ],
    detection: [
      {
        source: "AD CS Certificate Authority Audit Logs",
        signal:
          "Certificate issuance where the requested SAN UPN or SID does not match the enrolling principal, or issuance against authentication templates without manager approval.",
      },
      {
        source: "AD Configuration Partition Audit Logs",
        signal:
          "Changes to `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`, or write ACLs on objects under `CN=Public Key Services` outside change-control windows.",
      },
      {
        source: "IIS Web Enrollment & KDC Telemetry",
        signal:
          "NTLM authentication attempts to `/certsrv` by Domain Controller machine accounts, or KDC alerts for certificates failing strong SID mapping.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit an AD CS lab instance using Certipy and PSPKIAudit, remediate an ESC1 template and HTTP web enrollment exposure, and verify strong mapping.",
      tools: [
        "Certipy",
        "PSPKIAudit",
        "certutil.exe",
        "Locksmith",
      ],
      verificationSteps: [
        "Confirm Certipy or PSPKIAudit reports zero vulnerable ESC1-ESC8 templates or HTTP enrollment endpoints in the lab.",
        "Verify `EDITF_ATTRIBUTESUBJECTALTNAME2` is absent from `certutil -getreg policy\\EditFlags` and `AuditFilter` equals `127`.",
        "Confirm `StrongCertificateBindingEnforcement` equals `2` on every lab Domain Controller.",
        "Verify write ACLs on `CN=Certificate Templates` exclude all non-Tier-0 principals and CA audit logs record a test enrollment request.",
      ],
    },
    relatedIds: [56, 58, 60, 93],
  },
  {
    id: 60,
    slug: "60-ad-tiering-paws-auth-silos",
    stageId: 4,
    title: "AD Tiering Model (T0/T1/T2), PAWs & Authentication Silos",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Strictly isolating Tier 0 identity infrastructure (DCs, AD CS, Entra Connect) so privileged accounts never log onto lower-tier workstations, enforced via dedicated Privileged Access Workstations and Authentication Policies/Silos.",
    mentalModel:
      "Credentials cached on a machine inherit the security level of the least trustworthy software running on that machine. If a Domain Admin authenticates to a Tier 2 laptop or Tier 1 server, a lower-tier compromise immediately escalates to Tier 0. Enterprise tiering enforces a strict one-way control boundary where high-tier identities authenticate exclusively from dedicated PAWs to same-tier targets.",
    standards: [
      "MITRE D3FEND: Isolate & Harden",
      "Microsoft Enterprise Access Model",
      "CWE-250: Execution with Unnecessary Privileges",
    ],
    subtopics: [
      {
        title: "Three-Tier Control Plane Boundaries",
        explanation:
          "Partitions infrastructure into Tier 0 (AD, PKI, Identity Sync), Tier 1 (application servers), and Tier 2 (end-user workstations), barring downward logons.",
        keyMechanism:
          "Prevents lateral compromise of a user workstation from harvesting cached Tier 0 or Tier 1 credentials.",
      },
      {
        title: "Privileged Access Workstations (PAWs)",
        explanation:
          "Provides dedicated, application-allowlisted admin endpoints blocked from internet browsing, email, and untrusted productivity tools.",
        keyMechanism:
          "Eliminates phishing and browser exploit paths from the hardware used to administer Tier 0.",
      },
      {
        title: "GPO Logon-Deny Enforcement",
        explanation:
          "Applies Deny log on locally, Deny RDS, and Deny network logon policies on Tier 1 and Tier 2 OUs targeting Tier 0 admin groups.",
        keyMechanism:
          "Converts administrative policy into OS-enforced logon failure before credentials enter target memory.",
      },
      {
        title: "Kerberos Authentication Policies and Silos",
        explanation:
          "Binds Tier 0 accounts, PAWs, and Domain Controllers into an AD Authentication Silo with short TGT lifetimes and KDC host verification.",
        keyMechanism:
          "The KDC refuses to issue TGTs or service tickets when a Silo member attempts to authenticate from an unauthorized host.",
      },
    ],
    practicalExample: {
      title: "Isolating Tier 0 Administrators with AD Authentication Silos",
      scenario:
        "Tier 0 admins manage servers from everyday workstations with default 10-hour TGT lifetimes, exposing Domain Admin tickets in Tier 2 memory.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "audit-tier0-isolation.ps1",
        code: `# Check whether Tier 0 privileged accounts lack Authentication Policy Silos or Protected Users
$protectedSids = (Get-ADGroupMember -Identity "Protected Users" -Recursive).SID
$tier0Groups = @("Domain Admins", "Enterprise Admins")

foreach ($group in $tier0Groups) {
  Get-ADGroupMember -Identity $group -Recursive |
    Where-Object { $_.objectClass -eq "user" } |
    Get-ADUser -Properties AuthenticationPolicy, AuthenticationPolicySilo |
    Select-Object SamAccountName, AuthenticationPolicy, AuthenticationPolicySilo,
      @{ Name = "InProtectedUsers"; Expression = { $protectedSids -contains $_.SID } }
}`,
        annotation:
          "Reveals Tier 0 privileged accounts operating with null AuthenticationPolicySilo bindings or missing Protected Users enforcement, allowing unrestricted workstation logons.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Configure-Tier0AuthSilo.ps1",
        code: `Import-Module ActiveDirectory

# Create strict Tier 0 Authentication Policy (240-min TGT, Silo-bound source & target hosts)
$siloSddl = 'O:SYG:SYD:(XA;OICI;CR;;;WD;(@DEVICE.ad://ext/AuthenticationSilo == "Tier0-Silo"))'
New-ADAuthenticationPolicy -Name "Tier0-AuthPolicy" \`
  -UserTGTLifetimeMins 240 \`
  -UserAllowedToAuthenticateFrom $siloSddl \`
  -UserAllowedToAuthenticateTo $siloSddl \`
  -Enforce

# Create Tier 0 Silo and bind Tier 0 users, PAWs, and Domain Controllers
New-ADAuthenticationPolicySilo -Name "Tier0-Silo" \`
  -UserAuthenticationPolicy "Tier0-AuthPolicy" \`
  -ComputerAuthenticationPolicy "Tier0-AuthPolicy" \`
  -ServiceAuthenticationPolicy "Tier0-AuthPolicy" \`
  -Enforce

Grant-ADAuthenticationPolicySiloAccess -Identity "Tier0-Silo" -Account "adm-tier0-alice","PAW-T0-01$","DC01$"
Set-ADUser -Identity "adm-tier0-alice" -AuthenticationPolicySilo "Tier0-Silo"
Set-ADComputer -Identity "PAW-T0-01$" -AuthenticationPolicySilo "Tier0-Silo"`,
        annotation:
          "Enforces a 4-hour TGT cap and binds Tier 0 users, PAWs, and DCs inside an enforced Kerberos Authentication Policy Silo using `@DEVICE.ad://ext/AuthenticationSilo` claims.",
      },
      walkthrough: [
        "Inventory all identity-plane dependencies (DCs, AD CS, Entra Connect, hypervisors, backup servers) and classify them as Tier 0.",
        "Enable KDC Claims, Compound Authentication, and Kerberos Armoring (FAST) via GPO as prerequisites for Silo evaluation.",
        "Deploy GPO logon-deny rules blocking Tier 0 accounts from interactive and RDP logons on Tier 1 and Tier 2 OUs, and add Tier 0 admins to `Protected Users` to prevent NTLM fallback.",
        "Bind Tier 0 accounts, PAW machines, and Domain Controllers into an enforced Authentication Policy Silo and verify cross-tier logons are denied.",
      ],
    },
    caveats: [
      {
        title: "Under-Classified Tier 0 Control Dependencies",
        detail:
          "Backup servers, hypervisor hosts, EDR consoles, and CI runners managing DCs are effectively Tier 0; leaving them in Tier 1 invalidates the model.",
      },
      {
        title: "Kerberos Armoring (FAST) Prerequisite",
        detail:
          "Authentication Policies and Silos require enabling KDC claims and Kerberos armoring via GPO before compound host checks enforce.",
      },
      {
        title: "NTLM Fallback Bypasses Kerberos Silo Constraints",
        detail:
          "Authentication Policy Silos only evaluate Kerberos ticket requests; unless Tier 0 accounts are also in `Protected Users` or NTLM is restricted, NTLM logons bypass Silo host checks.",
      },
    ],
    edgeCases: [
      {
        title: "Cross-Tier Service Accounts",
        scenario:
          "A single monitoring or patching service account holding local admin across both Tier 0 DCs and Tier 2 workstations creates a bidirectional bridge across tiers.",
        mitigation:
          "Separate service accounts strictly per tier using tier-scoped gMSAs with no cross-tier privileges.",
      },
      {
        title: "Break-Glass Lockout During KDC Degradation",
        scenario:
          "Binding emergency accounts to PAW-only silos can block recovery if all PAWs or Kerberos armoring hosts fail simultaneously.",
        mitigation:
          "Maintain offline-stored break-glass Tier 0 accounts excluded from Silo host constraints and wired to critical SIEM alerts on any use.",
      },
      {
        title: "Hybrid Cloud-to-On-Prem Sync Bridges",
        scenario:
          "Compromising Entra ID Global Admins or an on-prem Entra Connect server allows cross-plane privilege escalation.",
        mitigation:
          "Treat Entra Connect servers as Tier 0, enforce phishing-resistant MFA on cloud admins, and separate cloud and on-prem admin identities.",
      },
    ],
    detection: [
      {
        source: "Domain Controller KDC & Authentication Logs",
        signal:
          "KDC ticket denials citing Authentication Policy Silo mismatches or any Tier 0 interactive/RDP logon attempt originating from a Tier 1 or Tier 2 workstation.",
      },
      {
        source: "Directory Configuration & GPO Audit Logs",
        signal:
          "Modifications to `msDS-AssignedAuthNPolicySilo`, PAW computer group memberships, or Tier 1/2 logon-deny GPO links outside approved change tickets.",
      },
      {
        source: "SIEM Break-Glass & Session Correlation",
        signal:
          "Any authentication event by an excluded break-glass Tier 0 account or a Tier 0 network session originating outside dedicated PAW VLANs.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure a Tier 0 Authentication Policy Silo and GPO logon restrictions in a lab domain, then verify logon rejection from a Tier 2 workstation.",
      tools: [
        "PowerShell AD Module",
        "Group Policy Management Console",
        "BloodHound CE",
        "PingCastle",
      ],
      verificationSteps: [
        "Verify `AuthenticationPolicySilo` is assigned and enforced on test Tier 0 users, PAWs, and Domain Controllers.",
        "Attempt an interactive or RDP logon with a Tier 0 user on a Tier 2 workstation and confirm KDC/GPO denial.",
        "Confirm the Tier 0 user is in `Protected Users` so NTLM fallback cannot circumvent Silo host restrictions.",
        "Re-run BloodHound CE and confirm zero Tier 0 `HasSession` edges exist on Tier 1 or Tier 2 hosts.",
      ],
    },
    relatedIds: [56, 57, 61, 70],
  },
  {
    id: 61,
    slug: "61-windows-credential-protocol-hardening",
    stageId: 4,
    title: "Windows Credential & Legacy Protocol Hardening",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Eliminating lateral movement and offline cracking via Windows LAPS (unique local admin passwords), gMSAs (240-char auto-rotated service passwords), Protected Users group, Credential Guard, LSA Protection (RunAsPPL), AES-only Kerberos, SMB/LDAP signing + channel binding, and disabling LLMNR/SMBv1/NTLMv1.",
    mentalModel:
      "Most enterprise lateral movement relies on identical local secrets, unprotected user-mode credential caches, and downgradeable legacy protocols. Hardening replaces shared secrets with unique auto-rotated credentials (LAPS, gMSA), isolates secrets in hardware-backed virtualization (Credential Guard, RunAsPPL), and strips legacy protocols (NTLMv1, RC4, SMBv1) from the network.",
    standards: [
      "CIS Microsoft Windows Benchmark",
      "MITRE D3FEND: Harden",
      "NIST SP 800-53: IA-5 & SC-8",
    ],
    subtopics: [
      {
        title: "Windows LAPS and gMSAs",
        explanation:
          "Assigns unique, encrypted local administrator passwords per host via Windows LAPS and replaces static user service credentials with 240-character auto-rotated gMSAs.",
        keyMechanism:
          "Eliminates lateral Pass-the-Hash reuse of shared local administrator or service passwords.",
      },
      {
        title: "LSASS and VBS Memory Isolation",
        explanation:
          "Enables LSA Protection (RunAsPPL) and VBS Credential Guard so NTLM hashes and Kerberos TGTs live in an isolated hypervisor container.",
        keyMechanism:
          "Blocks even SYSTEM-level processes from reading raw secrets out of lsass.exe memory.",
      },
      {
        title: "Protected Users Security Group",
        explanation:
          "Automatically disables NTLM, RC4/DES, credential caching, and delegation for privileged accounts while capping TGT lifetimes at 4 hours.",
        keyMechanism:
          "Prevents privileged accounts from leaving reusable hashes or weak keys on endpoints.",
      },
      {
        title: "NTLMv1, SMBv1, and RC4 Deprecation",
        explanation:
          "Sets LmCompatibilityLevel=5 (NTLMv2 only, refuse LM/NTLMv1), disables SMBv1 and LLMNR, and restricts Kerberos to AES.",
        keyMechanism:
          "Removes cryptographically broken and unauthenticated legacy authentication paths.",
      },
    ],
    practicalExample: {
      title: "Hardening LSASS, NTLM Compatibility, and Windows LAPS",
      scenario:
        "Workstations share a uniform local admin password, permit NTLMv1 responses, and run LSASS without Protected Process Light or Credential Guard.",
      vulnerableOrAttack: {
        language: "powershell",
        filename: "check-credential-exposure.ps1",
        code: `# Inspect LSASS PPL, VBS Credential Guard, WDigest, NTLM level, and LAPS settings
$lsa = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa"
$dg = Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard" -ErrorAction SilentlyContinue
$wdigest = Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest" -ErrorAction SilentlyContinue
[PSCustomObject]@{
  RunAsPPL             = $lsa.RunAsPPL
  LmCompatibilityLevel = $lsa.LmCompatibilityLevel
  VbsEnabled           = $dg.EnableVirtualizationBasedSecurity
  LsaCfgFlags          = $dg.LsaCfgFlags
  WDigestCleartext     = $wdigest.UseLogonCredential
  LapsPolicy           = (Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS" -ErrorAction SilentlyContinue).BackupDirectory
}`,
        annotation:
          "Audits registry controls; missing RunAsPPL, inactive VBS/DeviceGuard, WDigest cleartext enabled, LmCompatibilityLevel below 5, or absent LAPS exposes endpoints.",
      },
      hardenedOrDefense: {
        language: "powershell",
        filename: "Enable-WindowsCredentialHardening.ps1",
        code: `$lsaPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa"
$dgPath = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard"
New-Item -Path $dgPath -Force | Out-Null

# Enforce LSA Protection (1 = UEFI lock), NTLMv2 only (5), and disable WDigest cleartext cache
Set-ItemProperty -Path $lsaPath -Name "RunAsPPL" -Type DWord -Value 1
Set-ItemProperty -Path $lsaPath -Name "LmCompatibilityLevel" -Type DWord -Value 5
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest" -Name "UseLogonCredential" -Type DWord -Value 0

# Enable Virtualization-Based Security and Credential Guard (UEFI Lock = 1)
Set-ItemProperty -Path $dgPath -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 1
Set-ItemProperty -Path $dgPath -Name "RequirePlatformSecurityFeatures" -Type DWord -Value 1
Set-ItemProperty -Path $dgPath -Name "LsaCfgFlags" -Type DWord -Value 1

# Configure Windows LAPS AD backup (2 = AD) with encryption and 14-char complexity
$lapsPath = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS"
New-Item -Path $lapsPath -Force | Out-Null
Set-ItemProperty -Path $lapsPath -Name "BackupDirectory" -Type DWord -Value 2
Set-ItemProperty -Path $lapsPath -Name "PasswordLength" -Type DWord -Value 14
Set-ItemProperty -Path $lapsPath -Name "ADPasswordEncryptionEnabled" -Type DWord -Value 1

# Add human Tier 0 administrators to Protected Users
Add-ADGroupMember -Identity "Protected Users" -Members "adm-tier0-alice"`,
        annotation:
          "Enables RunAsPPL, VBS + Credential Guard via DeviceGuard policy, NTLMv2-only enforcement, WDigest disablement, encrypted Windows LAPS, and Protected Users membership.",
      },
      walkthrough: [
        "Verify TPM 2.0, UEFI Secure Boot, and virtualization support across endpoints before enabling VBS and Credential Guard.",
        "Configure `RunAsPPL`, `DeviceGuard` VBS + `LsaCfgFlags`, and `UseLogonCredential=0` via GPO and confirm active status through WMI after reboot.",
        "Deploy encrypted Windows LAPS GPOs (on DFL 2016+) and scope LAPS read permissions strictly per administrative tier.",
        "Set `LmCompatibilityLevel=5` and add human Tier 0 admins to `Protected Users` after validating Kerberos SPN compatibility.",
      ],
    },
    caveats: [
      {
        title: "Protected Users Breaks NTLM Dependencies",
        detail:
          "Protected Users hard-blocks NTLM authentication; legacy tools connecting by IP or lacking Kerberos SPNs will immediately fail.",
      },
      {
        title: "Credential Guard Silently Skips Unsupported Hardware",
        detail:
          "Hosts lacking UEFI Secure Boot or virtualization extensions will not activate VBS isolation unless validated via WMI.",
      },
      {
        title: "Domain Functional Level Requirement for Encrypted LAPS",
        detail:
          "Windows LAPS AD password encryption (`ADPasswordEncryptionEnabled=1`) requires at least Windows Server 2016 Domain Functional Level; lower DFLs reject encrypted backups.",
      },
    ],
    edgeCases: [
      {
        title: "IP-Address UNC Paths Force NTLM Fallback",
        scenario:
          "Connecting to \\\\10.0.1.5\\share bypasses Kerberos SPN lookup and forces NTLM, breaking Protected Users or NTLM-blocked environments.",
        mitigation:
          "Standardize all scripts and DFS links on DNS FQDNs so clients negotiate Kerberos.",
      },
      {
        title: "WDigest Cleartext Cache Regression",
        scenario:
          "Setting UseLogonCredential=1 in WDigest reintroduces cleartext passwords inside LSASS memory on compatible OS builds.",
        mitigation:
          "Enforce UseLogonCredential=0 via GPO and alert on registry modification.",
      },
      {
        title: "Over-Delegated LAPS Password Read ACLs",
        scenario:
          "Granting broad helpdesk groups read access to msLAPS-Password on Tier 1 or Tier 0 OUs collapses tier isolation.",
        mitigation:
          "Delegate Set-LapsADReadPasswordPermission strictly per tier OU and enable ADPasswordEncryptionEnabled.",
      },
    ],
    detection: [
      {
        source: "Endpoint Registry & LSA Integrity Telemetry",
        signal:
          "Unauthorized edits to `RunAsPPL`, `LsaCfgFlags`, or `WDigest\\UseLogonCredential`, or unsigned plugin load blocks against `lsass.exe`.",
      },
      {
        source: "Directory & LAPS Audit Telemetry",
        signal:
          "Bulk or out-of-tier reads of `msLAPS-EncryptedPassword` attributes, or any NTLMv1 logon hits appearing after `LmCompatibilityLevel=5` rollout.",
      },
      {
        source: "Fleet MDM / Endpoint Posture Checks",
        signal:
          "Drift alerts when `Win32_DeviceGuard` reports Credential Guard inactive or when managed hosts exceed the LAPS password rotation interval.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Configure Windows LAPS, RunAsPPL, Credential Guard, and Protected Users in a Windows lab and validate active isolation via WMI.",
      tools: [
        "PowerShell LAPS Module",
        "Group Policy Management",
        "HardeningKitty",
        "Sysinternals Process Explorer",
      ],
      verificationSteps: [
        "Query `Win32_DeviceGuard` via `Get-CimInstance` and confirm `SecurityServicesRunning` includes Credential Guard (`1`).",
        "Confirm `lsass.exe` runs as Protected Process Light (`PsProtectedSignerLsa-Light`) and `UseLogonCredential` equals `0`.",
        "Confirm `Get-LapsADPassword` retrieves a unique, encrypted password that rotates on schedule.",
        "Verify a `Protected Users` account fails NTLM-only authentication attempts in the lab.",
      ],
    },
    relatedIds: [57, 58, 60, 70],
  },
  {
    id: 62,
    slug: "62-phishing-resistant-mfa-fido2-webauthn",
    stageId: 4,
    title: "Phishing-Resistant MFA (FIDO2 / WebAuthn Passkeys & Hardware Keys)",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Cryptographically binding authentication to the exact relying-party domain via public-key challenges, neutralizing Adversary-in-the-Middle (AiTM) phishing proxies that defeat SMS OTP and TOTP.",
    mentalModel:
      "SMS codes, push approvals, and TOTP secrets are bearer proofs that an Adversary-in-the-Middle reverse proxy can relay transparently to the real site while stealing the resulting session cookie. WebAuthn/FIDO2 binds the signature inside the browser-authenticator boundary to the exact TLS origin and Relying Party ID, making assertions signed on a lookalike phishing domain cryptographically invalid at the legitimate IdP.",
    standards: [
      "NIST SP 800-63-4 (AAL2 / AAL3)",
      "W3C WebAuthn & FIDO2 CTAP2",
      "CWE-287: Improper Authentication",
    ],
    subtopics: [
      {
        title: "Origin-Bound Public-Key Challenges",
        explanation:
          "The authenticator signs a server challenge concatenated with clientDataJSON containing the exact browser origin and rpIdHash.",
        keyMechanism:
          "An AiTM proxy on login-corp.evil.test cannot obtain a signature valid for login.corp.com.",
      },
      {
        title: "Device-Bound Keys vs. Synced Passkeys",
        explanation:
          "Hardware-bound non-exportable keys (security keys, TPMs) satisfy NIST AAL3, while cloud-synced passkeys deliver phishing-resistant AAL2 usability.",
        keyMechanism:
          "AAGUID attestation filtering lets enterprises restrict privileged roles strictly to FIPS-validated hardware tokens.",
      },
      {
        title: "User Verification and Single-Use Challenges",
        explanation:
          "Mandating userVerification='required' enforces local PIN or biometric unlock on the authenticator alongside short-lived single-use challenges.",
        keyMechanism:
          "Prevents stolen unlocked keys or replayed assertions from authenticating without local user presence.",
      },
      {
        title: "Eliminating Phishable Fallback Factors",
        explanation:
          "Enforces Conditional Access / authentication strength policies that block SMS, voice, and TOTP fallback on protected accounts.",
        keyMechanism:
          "Removes downgrade buttons that AiTM proxies exploit to harvest weaker factors.",
      },
    ],
    practicalExample: {
      title: "Enforcing Origin-Bound WebAuthn Verification Over Phishable TOTP",
      scenario:
        "An enterprise app relies on 6-digit TOTP codes, enabling real-time Adversary-in-the-Middle proxy interception of both credentials and session cookies.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "phishable-totp-verify.ts",
        code: `import { authenticator } from "otplib";

export async function verifyLegacyMfa(userId: string, code: string) {
  const secret = await db.getTotpSecret(userId);
  // Vulnerable: TOTP validates only a shared 6-digit code with zero origin binding;
  // an AiTM reverse proxy forwards the code and captures the authenticated session.
  const valid = authenticator.check(code, secret);
  if (!valid) throw new Error("Invalid MFA code");
  return issueSession(userId);
}`,
        annotation:
          "Validates a phishable bearer TOTP code with no cryptographic binding to the browser's TLS origin.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "webauthn-verify.ts",
        code: `import {
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
} from "@simplewebauthn/server";

const ALLOWED_AAGUIDS = new Set(["2fc0579f-8113-47ea-b116-bb5a8db9202a"]);

export async function verifyPasskeyLogin(userId: string, response: AuthenticationResponseJSON) {
  const expectedChallenge = await challengeStore.consumeOnce(userId);
  const credential = await db.getCredentialById(userId, response.id);
  if (!credential) throw new Error("Unknown WebAuthn credential");

  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: "https://auth.corp.example",
    expectedRPID: "auth.corp.example",
    requireUserVerification: true,
    credential: {
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
    },
  });

  if (!verification.verified) throw new Error("WebAuthn verification failed");
  const nextCounter = verification.authenticationInfo.newCounter;
  if (credential.counter > 0 && nextCounter <= credential.counter) {
    throw new Error("Possible cloned authenticator detected");
  }
  if (credential.isAdmin && !ALLOWED_AAGUIDS.has(credential.aaguid)) {
    throw new Error("Admin login requires approved hardware key");
  }
  await db.updateCounter(credential.id, nextCounter);
  return issueSession(userId);
}`,
        annotation:
          "Verifies exact origin and rpID, atomically consumes single-use challenges, enforces userVerification, detects cloned-key counter regression, and enforces hardware AAGUID allowlisting for AAL3 admins.",
      },
      walkthrough: [
        "Generate a single-use random challenge tied to the authentication session and consume it atomically before verification to prevent replay.",
        "Look up the user's registered credential by `response.id` and verify exact `expectedOrigin`, `expectedRPID`, and `requireUserVerification: true`.",
        "Check non-zero `signCount` monotonicity to flag cloned roaming keys, and enforce approved hardware AAGUIDs for AAL3 admin accounts.",
        "Disable SMS, voice, and TOTP fallback paths in IdP authentication strength policies so AiTM proxies cannot force factor downgrades.",
      ],
    },
    caveats: [
      {
        title: "Phishable Fallback Negates FIDO2 Protection",
        detail:
          "Leaving SMS, email OTP, or TOTP active as a backup factor lets AiTM toolkits force users down the weak path.",
      },
      {
        title: "Broad Parent RP ID Scope",
        detail:
          "Setting rpId to a shared root domain allows compromised sibling subdomains to request valid assertions for sensitive apps.",
      },
      {
        title: "Enrollment and Lost-Key Recovery Weak Link",
        detail:
          "Phishing-resistant login is bypassed if initial key registration or lost-device recovery relies on phishable email links or weak helpdesk checks instead of time-limited Temporary Access Passes.",
      },
    ],
    edgeCases: [
      {
        title: "Cross-Origin Iframe Assertions",
        scenario:
          "Embedded login iframes fail WebAuthn unless Permissions-Policy delegates publickey-credentials-get, and allowing crossOrigin: true opens framing abuse risks.",
        mitigation:
          "Keep authentication at top-level origins and reject clientDataJSON assertions where crossOrigin is true.",
      },
      {
        title: "Synced Passkey Cloud-Recovery Hijacking",
        scenario:
          "If a synced passkey ecosystem can be recovered via weak SMS or email reset, compromising the cloud account compromises the passkeys.",
        mitigation:
          "Require non-exportable hardware-bound FIDO2 keys (enforced by AAGUID MDS policy) for AAL3 and administrative roles.",
      },
      {
        title: "Cloned Authenticator Counter Regression",
        scenario:
          "Ignoring signCount lets cloned roaming keys authenticate indefinitely alongside the legitimate hardware token.",
        mitigation:
          "Reject assertions where newCounter <= storedCounter (when counters are supported) and flag the credential for review.",
      },
    ],
    detection: [
      {
        source: "IdP / WebAuthn Verification Logs",
        signal:
          "Spikes in `expectedOrigin` or `rpIdHash` assertion verification failures indicating an active AiTM phishing proxy targeting employees.",
      },
      {
        source: "Conditional Access & Factor Strength Telemetry",
        signal:
          "Factor downgrade attempts from FIDO2 to legacy OTP, or admin logins presenting authenticator AAGUIDs outside the approved MDS allowlist.",
      },
      {
        source: "Credential Lifecycle & SignCount Alerts",
        signal:
          "Any `signCount` regression on a roaming hardware key (cloning indicator) or new passkey registration originating from an anomalous IP/device.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement a WebAuthn registration and login flow using @simplewebauthn/server, then test origin mismatch rejection in Chrome DevTools WebAuthn virtual authenticator.",
      tools: [
        "@simplewebauthn/server",
        "Chrome DevTools WebAuthn Tab",
        "FIDO Metadata Service (MDS)",
        "Playwright",
      ],
      verificationSteps: [
        "Register a virtual CTAP2 credential on `https://localhost` with `userVerification` required and confirm successful login.",
        "Modify `expectedOrigin` in a test harness and confirm verification rejects the assertion.",
        "Simulate a `signCount` regression (`newCounter <= storedCounter`) on a non-zero counter credential and confirm rejection.",
        "Confirm an unapproved AAGUID is rejected on an admin-scoped endpoint.",
      ],
    },
    relatedIds: [10, 63, 64, 67],
  },
  {
    id: 63,
    slug: "63-nist-800-63-4-identity-password-hygiene",
    stageId: 4,
    title: "NIST SP 800-63-4 Identity Proofing & Password Hygiene",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Replacing periodic password expiration and rigid composition rules with breached-password blocklists, long passphrases, rate limiting, and evidence-based identity proofing while prohibiting Knowledge-Based Verification (KBV) for identity verification.",
    mentalModel:
      "Arbitrary complexity rules and 90-day forced rotations push users toward predictable patterns (Winter2026!) while providing minimal security gain. NIST SP 800-63-4 aligns verification with real threat economics: encourage long passphrases, block compromised passwords via breach corpora, enforce memory-hard hashing plus rate limits, and replace guessable KBV trivia with authoritative evidence.",
    standards: [
      "NIST SP 800-63-4 (July 2025)",
      "OWASP ASVS 5.0 (Authentication)",
      "CWE-521: Weak Password Requirements",
    ],
    subtopics: [
      {
        title: "Length Over Composition and No Forced Rotation",
        explanation:
          "Requires at least 8 characters (15+ recommended when used as sole factor), supports 64+ characters including spaces/Unicode, and bans composition rules and arbitrary expiration.",
        keyMechanism:
          "Removes predictable character substitutions and encourages high-entropy multi-word passphrases.",
      },
      {
        title: "Breached-Password Screening",
        explanation:
          "Screens new and updated passwords against compromised credential lists, dictionary words, and context-specific strings (username, service name).",
        keyMechanism:
          "Prevents credential stuffing and predictable password reuse at registration time.",
      },
      {
        title: "Unicode Normalization and Rate Limiting",
        explanation:
          "Applies consistent Unicode NFKC/NFC normalization before Argon2id hashing and enforces strict throttling (100 or fewer consecutive failed attempts).",
        keyMechanism:
          "Prevents cross-OS encoding lockouts while capping online brute-force guesses.",
      },
      {
        title: "Evidence-Based Proofing Without KBV",
        explanation:
          "SP 800-63A-4 prohibits Knowledge-Based Verification (credit history or personal trivia) for identity proofing, mandating authoritative evidence validation.",
        keyMechanism:
          "Closes account-takeover paths built on public data-broker leaks and OSINT.",
      },
    ],
    practicalExample: {
      title: "Migrating Legacy Complexity & KBV Checks to NIST SP 800-63-4",
      scenario:
        "A registration service truncates passwords at 20 characters, demands special characters, allows breached passwords, and resets accounts via KBV questions.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "legacy-password-policy.ts",
        code: `import { createHash } from "node:crypto";

export function validateLegacyRegistration(password: string, securityAnswer: string) {
  // Flawed: rigid composition, short max length, no breach check, weak hash, KBV reset
  const regex = /^(?=.*[A-Z])(?=.*[!@#$]).{8,20}$/;
  if (!regex.test(password)) throw new Error("Must be 8-20 chars with symbol");
  if (!securityAnswer.trim()) throw new Error("Mother's maiden name required");
  return createHash("sha256").update(password).digest("hex");
}`,
        annotation:
          "Enforces SP 800-63-4 anti-patterns: composition regex, 20-char cap, missing breach check, fast SHA-256 hashing, and KBV recovery.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "nist-800-63-4-policy.ts",
        code: `import { createHash } from "node:crypto";
import argon2 from "argon2";

export async function validateAndHashPassword(rawPassword: string, email: string): Promise<string> {
  const normalized = rawPassword.normalize("NFKC");
  if (normalized.length < 15 || normalized.length > 128) {
    throw new Error("Passphrase must be 15 to 128 characters");
  }
  if (/[\\x00-\\x1F\\x7F]/.test(normalized)) {
    throw new Error("Control characters are not permitted");
  }
  const localPart = email.split("@")[0]?.toLowerCase() ?? "";
  if (localPart.length >= 4 && normalized.toLowerCase().includes(localPart)) {
    throw new Error("Passphrase cannot contain account identifier");
  }

  // k-anonymity SHA-1 prefix check with response padding and exact count parsing
  const sha1 = createHash("sha1").update(normalized).digest("hex").toUpperCase();
  const suffix = sha1.slice(5);
  const res = await fetch(\`https://api.pwnedpasswords.com/range/\${sha1.slice(0, 5)}\`, {
    headers: { "Add-Padding": "true" },
  });
  if (!res.ok) throw new Error("Breach screening unavailable");
  const breached = (await res.text()).split(/\\r?\\n/).some((line) => {
    const [hash, count] = line.split(":");
    return hash === suffix && Number(count) > 0;
  });
  if (breached) throw new Error("Password found in known data breaches");

  return argon2.hash(normalized, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
}`,
        annotation:
          "Applies NFKC normalization, allows 15-128 character passphrases, screens via padded k-anonymity breach lookup with exact count parsing, and hashes with Argon2id without KBV.",
      },
      walkthrough: [
        "Normalize candidate passphrases with `NFKC` and reject ASCII control characters while permitting spaces, Unicode, and long passphrases up to 128 characters.",
        "Reject context-specific terms (username/email local-part) and screen against a breached-password corpus via `Add-Padding: true` k-anonymity lookup.",
        "Parse `SUFFIX:COUNT` entries strictly (`count > 0`) so padded zero-count lines do not cause false positives, and fail closed if screening is unavailable.",
        "Hash with `Argon2id`, enforce online throttling (max 100 consecutive failed attempts), and eliminate KBV security questions from proofing and recovery.",
      ],
    },
    caveats: [
      {
        title: "Legacy Bcrypt 72-Byte Truncation",
        detail:
          "Bcrypt silently truncates inputs beyond 72 bytes, treating distinct long passphrases as identical unless migrated to Argon2id.",
      },
      {
        title: "Weak Recovery Bypasses Strong Passwords",
        detail:
          "Enforcing strict password rules fails if helpdesk agents or self-service portals still reset accounts using KBV trivia.",
      },
      {
        title: "Hard Lockouts Enable Targeted DoS",
        detail:
          "Locking accounts indefinitely after a few wrong guesses lets attackers lock out known users; prefer progressive rate limiting capped at 100 consecutive failed attempts per NIST SP 800-63B-4.",
      },
    ],
    edgeCases: [
      {
        title: "Unicode Normalization Collisions Across Clients",
        scenario:
          "Precomposed and decomposed Unicode characters (such as accented letters) produce different byte sequences across mobile and desktop keyboards.",
        mitigation:
          "Apply NFKC normalization identically before both breach screening and Argon2id hashing.",
      },
      {
        title: "KBV Prohibition in Identity Proofing & Recovery",
        scenario:
          "Legacy workflows asking credit-bureau trivia or security questions violate SP 800-63A-4 and fall to OSINT and breached data.",
        mitigation:
          "Replace KBV with validated authoritative identity evidence, cryptographic device possession, or supervised IAL3 proofing.",
      },
      {
        title: "Fail-Open Breach API Outages",
        scenario:
          "If an external breach-check API times out and the app fails open, attackers register compromised passwords during outage windows.",
        mitigation:
          "Host a local compressed prefix store or Bloom filter for deterministic, sub-millisecond fail-closed screening.",
      },
    ],
    detection: [
      {
        source: "Authentication & Rate-Limiter Telemetry",
        signal:
          "Low-and-slow password spraying across many usernames from rotating IPs or individual accounts hitting consecutive-failure rate thresholds.",
      },
      {
        source: "Password Change & Breach-Screening Logs",
        signal:
          "Elevated rejection rates for breached passwords during credential-stuffing waves, or breach-API timeout spikes that risk fail-open bypasses.",
      },
      {
        source: "Account Recovery & Support Portal Logs",
        signal:
          "Unusual spikes in password reset tickets or any legacy flow invoking deprecated KBV or manual identity-override paths.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement a NIST SP 800-63-4 password validator in TypeScript with NFKC normalization, k-anonymity HIBP screening, and Argon2id unit tests.",
      tools: [
        "Have I Been Pwned API",
        "argon2 (npm)",
        "OWASP ASVS 5.0 Checklist",
        "Vitest",
      ],
      verificationSteps: [
        "Verify a 16-character passphrase with spaces and accented Unicode normalizes identically across NFC/NFD inputs and hashes with Argon2id.",
        "Confirm a known breached password is rejected while a mocked padded `SUFFIX:0` line is accepted.",
        "Confirm control characters and email local-part substrings are rejected with deterministic errors.",
        "Verify arbitrary composition regexes, forced periodic expiry, and KBV security-question fields are absent from registration and recovery.",
      ],
    },
    relatedIds: [26, 62, 67, 121],
  },
  {
    id: 64,
    slug: "64-oauth-2-1-oidc-saml-hardening",
    stageId: 4,
    title: "OAuth 2.1, OIDC & SAML Federation Hardening",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Securing delegated authorization and SSO via PKCE, back-channel flows, single-audience validation, strict subject checks (avoiding audience-only trust policies), and preventing token interception.",
    mentalModel:
      "Federation relies on redirects and signed assertions crossing untrusted browser channels. Any wildcard redirect URI, missing PKCE verifier, or loose token validation policy lets an attacker intercept authorization codes or substitute a valid token from another tenant or issuer into an application that fails to verify issuer, audience, and subject together.",
    standards: [
      "OAuth 2.1 Draft & RFC 9700 (Security BCP)",
      "OWASP ASVS 5.0 (Authentication & Federation)",
      "CWE-347: Improper Verification of Cryptographic Signature",
    ],
    subtopics: [
      {
        title: "OAuth 2.1 Grant Consolidation",
        explanation:
          "Removes Implicit and Resource Owner Password Credentials flows, requiring Authorization Code with S256 PKCE across both public and confidential clients.",
        keyMechanism:
          "Binds authorization codes to a one-time cryptographic verifier so intercepted codes cannot be redeemed.",
      },
      {
        title: "Exact Redirect URI and State/Nonce Binding",
        explanation:
          "Enforces byte-for-byte redirect_uri matching alongside unguessable state (anti-CSRF) and OIDC nonce (anti-replay) parameters.",
        keyMechanism:
          "Prevents open-redirect code leakage and cross-site login CSRF injection.",
      },
      {
        title: "Strict Issuer, Audience, and Subject Checks",
        explanation:
          "Validates pinned signature algorithms, exact iss, single explicit aud, exp, and authoritative sub/tid claims rather than audience-only trust.",
        keyMechanism:
          "Blocks cross-tenant token confusion when sharing a multi-tenant cloud IdP.",
      },
      {
        title: "SAML Signature and Assertion Scoping",
        explanation:
          "Pins IdP signing certificates, verifies Recipient, AudienceRestriction, and InResponseTo, and extracts attributes only from the signed node.",
        keyMechanism:
          "Neutralizes XML Signature Wrapping (XSW) and assertion replay.",
      },
    ],
    practicalExample: {
      title: "Replacing Audience-Only OIDC Validation with Strict Issuer & PKCE",
      scenario:
        "A multi-tenant API validates only token signatures and audience claims while allowing wildcard redirect URIs, exposing it to cross-tenant token confusion.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "insecure-oidc-callback.ts",
        code: `import { jwtVerify, createRemoteJWKSet } from "jose";

const jwks = createRemoteJWKSet(new URL("https://idp.example/common/jwks"));

export async function verifyFederatedToken(token: string) {
  // Vulnerable: trusts any tenant issuer behind /common/jwks and skips explicit algorithm/tenant checks
  const { payload } = await jwtVerify(token, jwks, {
    audience: "api://saas-backend",
  });
  return { userId: payload.sub };
}`,
        annotation:
          "Relies on an audience-only trust policy against a shared multi-tenant JWKS endpoint without verifying iss or tenant ID.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "hardened-oauth21-oidc.ts",
        code: `import { jwtVerify, createRemoteJWKSet } from "jose";

const ALLOWED_ISSUER = "https://idp.example/tenants/t-98412/v2.0";
const EXPECTED_AUDIENCE = "api://saas-backend";
const jwks = createRemoteJWKSet(new URL(\`\${ALLOWED_ISSUER}/jwks\`));

export async function verifyFederatedTokenStrict(token: string, expectedNonce: string) {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: ALLOWED_ISSUER,
    audience: EXPECTED_AUDIENCE,
    algorithms: ["ES256", "RS256"],
    maxTokenAge: "15m",
  });

  if (payload.aud !== EXPECTED_AUDIENCE) {
    throw new Error("Multi-audience token rejected; single explicit audience required");
  }
  if (payload.tid !== "t-98412" || typeof payload.sub !== "string" || !payload.sub) {
    throw new Error("Invalid tenant or subject claim");
  }
  if (payload.nonce !== expectedNonce) {
    throw new Error("OIDC nonce mismatch");
  }
  return { tenantId: payload.tid, userId: payload.sub };
}`,
        annotation:
          "Pins tenant-specific JWKS, enforces exact issuer, strict single-string audience, allowed algorithms, max age, tenant ID, non-empty subject, and nonce.",
      },
      walkthrough: [
        "Enforce Authorization Code + S256 PKCE and exact byte-for-byte `redirect_uri` registration on the authorization server, removing Implicit and ROPC grants.",
        "Bind unguessable `state` and `nonce` values to an `HttpOnly` `SameSite` session cookie before redirecting to a per-provider callback path.",
        "Verify pinned asymmetric algorithms, exact `iss`, strict single `aud` (rejecting multi-audience arrays), `tid`, `sub`, and `nonce` on the backend.",
        "For SAML SPs, pin IdP certificates, enforce strict XML schema validation, and extract identity attributes exclusively from the signed Assertion node.",
      ],
    },
    caveats: [
      {
        title: "Audience-Only Trust on Shared IdPs",
        detail:
          "Validating only aud and signature against a multi-tenant IdP lets attackers mint valid tokens from their own tenant unless iss and tid are checked.",
      },
      {
        title: "Post-Callback Open Redirect Leakage",
        detail:
          "Exact redirect_uri validation still leaks authorization codes via Referer headers if the callback route blindly follows an unvalidated ?next= parameter.",
      },
      {
        title: "Long-Lived Refresh Tokens Without Rotation or Sender Binding",
        detail:
          "OAuth 2.1 requires public-client refresh tokens to be either sender-constrained or rotated on each use with reuse detection to revoke stolen token families.",
      },
    ],
    edgeCases: [
      {
        title: "SAML XML Signature Wrapping (XSW)",
        scenario:
          "If signature verification checks any signed element in the XML document while business logic reads the first unsigned <Assertion>, attackers forge arbitrary user attributes.",
        mitigation:
          "Configure strict schema validation and extract identity claims exclusively from the XML node referenced by the verified Signature Reference URI.",
      },
      {
        title: "OAuth Multi-IdP Mix-Up Attacks",
        scenario:
          "Sharing a single /callback URL across multiple OAuth providers lets a rogue provider redirect victim authorization codes to the wrong token endpoint.",
        mitigation:
          "Use distinct per-provider callback paths (/callback/{provider}) or enforce RFC 9207 iss verification on authorization responses.",
      },
      {
        title: "PKCE Downgrade to Plain or Optional",
        scenario:
          "Servers accepting code_challenge_method=plain or optional PKCE let intermediaries strip the verifier during code interception.",
        mitigation:
          "Require S256 PKCE unconditionally for every client and reject authorization requests lacking code_challenge.",
      },
    ],
    detection: [
      {
        source: "Authorization Server & OIDC Token Logs",
        signal:
          "Spikes in PKCE `code_verifier` mismatch errors, authorization-code replay attempts, or legacy Implicit/ROPC grant requests.",
      },
      {
        source: "API Gateway / Token Validation Logs",
        signal:
          "Repeated 401 rejections for unexpected `iss`, mismatched `tid`, multi-audience `aud` arrays, or unapproved JWT signing algorithms.",
      },
      {
        source: "SAML Service Provider Audit Logs",
        signal:
          "XML signature verification errors, duplicate `AssertionID` replays, or `InResponseTo` correlation mismatches.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Audit a test OIDC and SAML service provider for PKCE enforcement, cross-tenant issuer checks, and SAML XML Signature Wrapping resilience.",
      tools: [
        "jose (Node/TypeScript)",
        "Burp Suite SAML Raider",
        "oauth2-proxy",
        "Nuclei",
      ],
      verificationSteps: [
        "Confirm token requests without a valid S256 `code_verifier` fail at the local lab token endpoint.",
        "Submit a valid token from a different tenant issuer and verify the backend rejects it with HTTP 401.",
        "Submit a signed JWT containing a multi-audience array (`aud: [\"api://saas-backend\", \"api://other\"]`) and confirm single-audience rejection.",
        "Test a duplicated unsigned SAML Assertion payload in the lab SP and confirm XML validation rejects it.",
      ],
    },
    relatedIds: [12, 28, 65, 120],
  },
  {
    id: 65,
    slug: "65-sender-constrained-tokens-dpop-mtls",
    stageId: 4,
    title:
      "Sender-Constrained Tokens (DPoP RFC 9449, mTLS RFC 8705) & Token Exchange (RFC 8693)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Cryptographically binding OAuth access tokens to a client's private key or certificate so stolen bearer tokens cannot be replayed, and down-scoping delegated tokens across multi-hop calls with CAEP real-time revocation.",
    mentalModel:
      "Standard OAuth Bearer tokens grant access to anyone who holds the token string, making log leaks, browser storage theft, or proxy interception fatal. Sender-constraining (DPoP or mTLS) binds the token to a client's private key via a cnf thumbprint claim, while RFC 8693 Token Exchange down-scopes privileges across microservice hops and CAEP provides near-real-time revocation.",
    standards: [
      "RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)",
      "RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication",
      "RFC 8693 (Token Exchange) & OpenID CAEP",
    ],
    subtopics: [
      {
        title: "DPoP Proof-of-Possession (RFC 9449)",
        explanation:
          "Public clients hold a non-exportable asymmetric key pair and attach a signed DPoP proof JWT per HTTP request matching the token's cnf.jkt thumbprint.",
        keyMechanism:
          "Stolen access tokens fail outside the originating client because the attacker lacks the bound private key.",
      },
      {
        title: "mTLS Certificate Binding (RFC 8705)",
        explanation:
          "Confidential services bind issued tokens to their TLS client certificate SHA-256 thumbprint (cnf.x5t#S256) verified during the TLS handshake.",
        keyMechanism:
          "Prevents replaying leaked backend tokens from unauthorized hosts.",
      },
      {
        title: "Scoped Token Exchange (RFC 8693)",
        explanation:
          "Replaces forwarding broad user tokens across downstream microservices with explicit token exchanges that narrow audience and scope while recording act delegation chains.",
        keyMechanism:
          "Prevents confused-deputy privilege escalation across internal service hops.",
      },
      {
        title: "CAEP Continuous Token Revocation",
        explanation:
          "Streams Shared Signals / CAEP events (session revoked, credential compromise) between IdPs and APIs so invalidated tokens are rejected immediately before exp.",
        keyMechanism:
          "Closes the gap between stateless JWT lifetimes and real-time compromise detection.",
      },
    ],
    practicalExample: {
      title: "Verifying DPoP Proofs and JWK Thumbprints on a Protected API",
      scenario:
        "A banking API relies on Bearer JWTs, allowing an attacker who extracts a token from proxy logs to replay transfer requests from an external server.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "bearer-only-middleware.ts",
        code: `import { jwtVerify } from "jose";

export async function authorizeTransferBearer(authHeader: string, jwks: Parameters<typeof jwtVerify>[1]) {
  const token = authHeader.replace(/^Bearer\\s+/i, "");
  // Vulnerable: any caller holding the bearer string can invoke transfers from any host
  const { payload } = await jwtVerify(token, jwks, { audience: "api://transfers" });
  return payload;
}`,
        annotation:
          "Accepts plain Bearer tokens without proof-of-possession, enabling replay from any host upon token leakage.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "dpop-verify-middleware.ts",
        code: `import { createHash } from "node:crypto";
import { jwtVerify, calculateJwkThumbprint, EmbeddedJWK } from "jose";

const EXPECTED_ISSUER = "https://idp.corp.example";

export async function authorizeTransferDPoP(
  authHeader: string,
  dpopHeader: string,
  method: string,
  canonicalUrl: string,
  jwks: Parameters<typeof jwtVerify>[1],
  replayCache: { addIfAbsent: (key: string, ttlSec: number) => Promise<boolean> },
) {
  if (!/^DPoP\\s+/i.test(authHeader)) throw new Error("DPoP scheme required");
  const accessToken = authHeader.replace(/^DPoP\\s+/i, "").trim();

  const { payload: at } = await jwtVerify(accessToken, jwks, {
    issuer: EXPECTED_ISSUER,
    audience: "api://transfers",
    algorithms: ["ES256", "RS256"],
  });
  const expectedJkt = (at.cnf as { jkt?: string } | undefined)?.jkt;
  if (!expectedJkt) throw new Error("Access token missing cnf.jkt binding");

  const { payload: proof, protectedHeader } = await jwtVerify(dpopHeader, EmbeddedJWK, {
    typ: "dpop+jwt",
    algorithms: ["ES256"],
    maxTokenAge: "60s",
  });

  if (!protectedHeader.jwk || typeof proof.jti !== "string" || !proof.jti) {
    throw new Error("DPoP proof missing embedded JWK or jti");
  }
  if (proof.htm !== method.toUpperCase() || proof.htu !== canonicalUrl) {
    throw new Error("DPoP method/URL mismatch");
  }
  const ath = createHash("sha256").update(accessToken).digest("base64url");
  if (proof.ath !== ath) throw new Error("DPoP access token hash mismatch");

  const actualJkt = await calculateJwkThumbprint(protectedHeader.jwk);
  if (actualJkt !== expectedJkt) throw new Error("DPoP key thumbprint mismatch");

  const fresh = await replayCache.addIfAbsent(\`dpop:\${actualJkt}:\${proof.jti}\`, 120);
  if (!fresh) throw new Error("Replayed DPoP jti detected");

  return at;
}`,
        annotation:
          "Verifies DPoP scheme, pinned access-token issuer/algorithms, cnf.jkt thumbprint match, non-empty jti/JWK, normalized htm/htu binding, SHA-256 ath hash, 60s window, and atomic jti replay cache.",
      },
      walkthrough: [
        "Require the `DPoP` authorization scheme and verify the access token with pinned issuer, audience, algorithms, and a present `cnf.jkt` key thumbprint.",
        "Validate the `dpop+jwt` proof signature against its embedded public JWK, enforcing non-empty `jti`, bounded `iat` age, and matching `cnf.jkt` thumbprint.",
        "Verify `htm` (uppercase HTTP method), canonical external `htu` (without query/fragment), SHA-256 `ath` access-token hash, and atomic `(jkt, jti)` deduplication in Redis.",
        "Use RFC 8693 Token Exchange to down-scope downstream microservice calls and subscribe resource servers to CAEP streams for immediate mid-session revocation.",
      ],
    },
    caveats: [
      {
        title: "TLS Termination Breaks Downstream mTLS Binding",
        detail:
          "An ingress proxy terminating mTLS without forwarding a verified client cert breaks cnf.x5t#S256 checks on backend services.",
      },
      {
        title: "DPoP Does Not Defeat Active Origin XSS",
        detail:
          "While DPoP stops off-device token exfiltration, active XSS running inside the victim browser can still invoke the WebCrypto key to sign live proofs.",
      },
      {
        title: "Browser Key Eviction on Public Clients",
        detail:
          "Non-exportable WebCrypto DPoP key pairs stored in IndexedDB can be evicted by browser storage pressure, requiring clean re-authentication and re-binding flows.",
      },
    ],
    edgeCases: [
      {
        title: "DPoP jti Replay and Client Clock Skew",
        scenario:
          "Without jti deduplication, an attacker intercepting a single DPoP proof can replay that exact request within the iat window; overly strict iat windows break mobile clients with clock drift.",
        mitigation:
          "Enforce a bounded iat skew (e.g., 60 seconds), deduplicate (jkt, jti) in Redis, and issue server-generated DPoP-Nonce headers on sensitive endpoints.",
      },
      {
        title: "Reverse Proxy htu Normalization Mismatch",
        scenario:
          "Internal HTTP/port rewriting or trailing query strings cause the backend's expected htu to diverge from the client's signed external URL.",
        mitigation:
          "Compute expected htu from the canonical external scheme, host, and path without query or fragment components per RFC 9449.",
      },
      {
        title: "Token Passthrough vs. RFC 8693 Down-Scoping",
        scenario:
          "Forwarding an upstream user token across multi-hop microservices exposes broad scopes to compromised downstream services.",
        mitigation:
          "Exchange tokens at each service boundary using RFC 8693, reducing audience and scope while auditing the act claim.",
      },
    ],
    detection: [
      {
        source: "API Gateway / Resource Server DPoP Logs",
        signal:
          "`cnf.jkt` thumbprint mismatches, `ath` hash mismatches, or plain `Bearer` downgrade attempts on sender-constrained API routes.",
      },
      {
        source: "Redis Replay Cache & Nonce Telemetry",
        signal:
          "Duplicate `(jkt, jti)` proof replay rejections or sustained `DPoP-Nonce` challenge failures from an active token holder.",
      },
      {
        source: "Token Exchange & CAEP Receiver Logs",
        signal:
          "RFC 8693 exchange requests attempting scope expansion across service hops, or CAEP revocation stream lag exceeding SLA thresholds.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement a DPoP proof client and Express/Hono verification middleware with Redis jti replay protection and test clock-skew and replay rejections.",
      tools: [
        "jose",
        "Redis / Valkey",
        "curl",
        "Vitest",
      ],
      verificationSteps: [
        "Send a valid DPoP request to `http://localhost` and verify `cnf.jkt`, `htm`/`htu`, and `ath` checks pass.",
        "Submit the same access token with a plain `Bearer` scheme or a mismatched signing key and confirm HTTP 401 rejection.",
        "Replay the exact same DPoP header a second time and verify HTTP 401 `jti` replay rejection.",
        "Modify the request URL path or HTTP method and confirm `htm`/`htu` validation fails.",
      ],
    },
    relatedIds: [28, 64, 66, 118],
  },
  {
    id: 66,
    slug: "66-workload-identity-spiffe-spire",
    stageId: 4,
    title: "Workload & Non-Human Identity Attestation (SPIFFE / SPIRE)",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Replacing static API keys and long-lived secrets with short-lived, auto-rotated X.509-SVIDs or JWT-SVIDs issued via platform attestation (kernel, kubelet, cloud metadata).",
    mentalModel:
      "Static API keys and long-lived service credentials leak through environment variables, Git commits, and pod snapshots, and rarely rotate cleanly. SPIFFE/SPIRE shifts non-human authentication from static secret possession to runtime platform attestation: kernel, kubelet, and cloud metadata prove what a workload actually is before issuing an ephemeral cryptographic SVID rotated automatically in memory.",
    standards: [
      "CNCF SPIFFE / SPIRE Specifications",
      "NIST SP 800-207: Zero Trust Architecture",
      "CWE-798: Use of Hard-coded Credentials",
    ],
    subtopics: [
      {
        title: "Cryptographic Workload URIs (SPIFFE IDs)",
        explanation:
          "Encodes logical workload identity (spiffe://trust-domain/ns/prod/sa/checkout) inside X.509-SVID SANs or JWT-SVID sub claims.",
        keyMechanism:
          "Decouples authorization from ephemeral IP addresses and static bearer secrets.",
      },
      {
        title: "Two-Stage Node and Workload Attestation",
        explanation:
          "SPIRE Server attests the host node (cloud IID, TPM, Kubernetes PSAT) before SPIRE Agent verifies local workload selectors (UID, cgroup, pod SA).",
        keyMechanism:
          "Eliminates secret-zero bootstrap problems without baking credentials into container images.",
      },
      {
        title: "In-Memory Ephemeral SVID Rotation",
        explanation:
          "Streams 1-to-4-hour X.509-SVIDs directly over the Workload API Unix domain socket with automatic rotation at half-life.",
        keyMechanism:
          "Limits stolen certificate blast radius to minutes without disk writes or pod restarts.",
      },
      {
        title: "Cross-Domain Trust Bundle Federation",
        explanation:
          "Publishes public CA bundles across clusters and clouds so workloads verify peers in external trust domains via mTLS.",
        keyMechanism:
          "Establishes multi-cloud machine identity without sharing root private keys.",
      },
    ],
    practicalExample: {
      title: "Replacing Static Kubernetes API Keys with SPIRE Workload Attestation",
      scenario:
        "A payment service authenticates to an internal ledger using a static API key injected via Kubernetes Secret environment variables.",
      vulnerableOrAttack: {
        language: "yaml",
        filename: "static-secret-deploy.yaml",
        code: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledger-client
  namespace: payments
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/corp/ledger-client:1.4.2
          env:
            # Vulnerable: static non-expiring credential exposed via env/pod inspect
            - name: LEDGER_API_KEY
              valueFrom:
                secretKeyRef:
                  name: ledger-static-creds
                  key: api-key`,
        annotation:
          "Relies on a static Kubernetes Secret environment variable that does not rotate automatically and leaks on container/env inspection.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "spire-workload-deploy.yaml",
        code: `apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: payments-ledger-client
spec:
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: payments
  podSelector:
    matchLabels:
      app: ledger-client
  workloadSelectorTemplates:
    - "k8s:sa:ledger-client"
    - "k8s:container-name:app"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledger-client
  namespace: payments
spec:
  template:
    metadata:
      labels:
        app: ledger-client
    spec:
      serviceAccountName: ledger-client
      automountServiceAccountToken: false
      containers:
        - name: app
          image: ghcr.io/corp/ledger-client:1.4.2
          volumeMounts:
            - name: spiffe-workload-api
              mountPath: /spiffe-workload-api
              readOnly: true
      volumes:
        - name: spiffe-workload-api
          csi:
            driver: csi.spiffe.io
            readOnly: true`,
        annotation:
          "Scopes `ClusterSPIFFEID` with an explicit `namespaceSelector` and container/SA selectors, disables static SA token automounting, and mounts the read-only SPIRE CSI Workload API socket.",
      },
      walkthrough: [
        "Deploy SPIRE Server and Agent with node attestation (K8s PSAT or cloud IID) and the read-only SPIFFE CSI driver.",
        "Define a tightly scoped `ClusterSPIFFEID` pairing `namespaceSelector`, `podSelector`, dedicated ServiceAccount, and container-name selectors.",
        "Set `automountServiceAccountToken: false`, remove static Kubernetes Secret env vars, and mount the CSI Workload API socket.",
        "Establish mTLS via SPIFFE SDKs or Envoy SDS so peers authorize exact SPIFFE ID URIs and rotate X.509-SVIDs in memory without downtime.",
      ],
    },
    caveats: [
      {
        title: "Overly Broad Workload Selectors",
        detail:
          "Registering entries using only k8s:ns:default lets any pod in that namespace obtain the SVID; always pair namespace with dedicated ServiceAccount or image digest selectors.",
      },
      {
        title: "Host Socket Access Risk",
        detail:
          "Privileged containers or hostPath escapes able to impersonate pod metadata on the node can spoof Workload API queries unless Restricted Pod Security Standards are enforced.",
      },
      {
        title: "SPIRE Server Availability and Short SVID TTLs",
        detail:
          "Because X.509-SVIDs expire within 1 to 4 hours, prolonged SPIRE Server or upstream CA outages trigger cascading mTLS failures once active workloads pass expiry.",
      },
    ],
    edgeCases: [
      {
        title: "SVID Rotation Race Conditions on Long-Lived Connections",
        scenario:
          "Applications that read an X.509-SVID file once at startup drop connections abruptly when the 1-hour certificate expires.",
        mitigation:
          "Use native SPIFFE SDKs or Envoy SDS to subscribe to the Workload API gRPC stream and hot-swap SVIDs at 50% TTL without dropping connections.",
      },
      {
        title: "JWT-SVID Bearer Replay Across Hops",
        scenario:
          "Sending a JWT-SVID over plain TLS without strict aud validation allows a compromised intermediate service to replay the token to another API.",
        mitigation:
          "Prefer X.509-SVID mTLS between services and pin JWT-SVID aud claims to the exact target recipient URI.",
      },
      {
        title: "Stale Federated Trust Bundles",
        scenario:
          "If automated trust-bundle polling fails silently during a peer CA rotation, cross-cluster mTLS outages or acceptance of revoked CAs can occur.",
        mitigation:
          "Monitor SPIFFE bundle refresh metrics and enforce short federation refresh intervals with alerting on sync failures.",
      },
    ],
    detection: [
      {
        source: "SPIRE Server & Agent Audit Logs",
        signal:
          "Node attestation rejections, unexpected `ClusterSPIFFEID` selector modifications, or anomalous SVID minting bursts for sensitive namespaces.",
      },
      {
        source: "Envoy / Service Mesh mTLS Telemetry",
        signal:
          "Handshake failures citing untrusted SPIFFE ID URIs, expired X.509-SVIDs, or failed federated trust-bundle synchronization.",
      },
      {
        source: "Kubernetes Audit & Admission Logs",
        signal:
          "Workload manifests requesting privileged security contexts or `hostPath` volumes targeting the node's SPIRE Agent socket directory.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy SPIRE on a local kind Kubernetes cluster, attest two pods with ClusterSPIFFEID, and verify live mTLS SVID rotation.",
      tools: [
        "SPIRE (spire-server / spire-agent)",
        "kind (Kubernetes in Docker)",
        "Envoy Proxy (SDS)",
        "openssl",
      ],
      verificationSteps: [
        "Inspect the attested pod's X.509-SVID SAN URI and confirm it matches `spiffe://prod.corp.internal/ns/payments/sa/ledger-client`.",
        "Configure a short 5-minute SVID TTL in lab mode and verify certificate serial numbers rotate automatically without restarting the pod.",
        "Confirm no static ServiceAccount JWT is mounted inside the pod filesystem when `automountServiceAccountToken: false` is set.",
        "Confirm a pod using a different ServiceAccount or placed in another namespace with label `app: ledger-client` fails to retrieve the SVID.",
      ],
    },
    relatedIds: [65, 67, 76, 93],
  },
  {
    id: 67,
    slug: "67-zero-trust-policy-engine-nist-800-207",
    stageId: 4,
    title: "Zero Trust Policy Engine & Continuous Reauthentication (NIST SP 800-207)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Evaluating every resource request dynamically at Policy Enforcement Points using user assurance, endpoint posture (EDR/patches), and behavioral anomalies rather than network location.",
    mentalModel:
      "Perimeter security assumes internal networks and long-lived VPN sessions remain trustworthy after login. NIST SP 800-207 replaces implicit network trust with per-request evaluation: an inline Policy Enforcement Point (PEP) intercepts every call and consults a Policy Decision Point (PDP) that scores user assurance, fresh endpoint posture, and behavioral signals before granting ephemeral access.",
    standards: [
      "NIST SP 800-207: Zero Trust Architecture",
      "NIST SP 800-63-4 & OpenID CAEP/SSF",
      "MITRE D3FEND: Isolate & Detect",
    ],
    subtopics: [
      {
        title: "Decoupled PDP and PEP Architecture",
        explanation:
          "Separates inline Policy Enforcement Points (API gateways, Envoy, identity-aware proxies) from the central Policy Engine and Policy Administrator.",
        keyMechanism:
          "Every request fails closed unless explicitly authorized by current policy evaluation.",
      },
      {
        title: "Multi-Signal Context Evaluation",
        explanation:
          "Combines user authentication strength (AAL2/AAL3 FIDO2), real-time device posture (MDM compliance, EDR health, patch age), and resource sensitivity.",
        keyMechanism:
          "Eliminates IP allowlists and subnet location as sufficient proof of trust.",
      },
      {
        title: "Continuous Reauthentication and Session Revocation",
        explanation:
          "Ingests live telemetry and CAEP/SSF risk events to terminate or downgrade active sessions mid-flight when EDR disables or risk spikes.",
        keyMechanism:
          "Shrinks attacker dwell time after endpoint or session compromise from hours to seconds.",
      },
      {
        title: "Risk-Triggered Step-Up Friction",
        explanation:
          "Requests fresh FIDO2 reauthentication only when behavioral anomalies or sensitive actions occur, preserving low friction for healthy baseline traffic.",
        keyMechanism:
          "Balances strict Zero Trust assurance with operational usability.",
      },
    ],
    practicalExample: {
      title: "Enforcing User Assurance and Device Posture in an OPA Policy Engine",
      scenario:
        "An internal admin portal trusts any session originating from the corporate VPN subnet for 12 hours regardless of device EDR status or MFA phishing resistance.",
      vulnerableOrAttack: {
        language: "rego",
        filename: "legacy-perimeter-policy.rego",
        code: `package authz.admin

import rego.v1

default allow := false

# Vulnerable: implicit network trust based solely on VPN CIDR and basic login
allow if {
  net.cidr_contains("10.200.0.0/16", input.source_ip)
  input.auth.authenticated == true
}`,
        annotation:
          "Grants administrative access based solely on VPN IP range and prior login without checking phishing-resistant MFA or live device health.",
      },
      hardenedOrDefense: {
        language: "rego",
        filename: "zero-trust-pdp.rego",
        code: `package authz.admin

import rego.v1

default allow := false

# Require AAL3 FIDO2 auth, explicit non-revoked CAEP state, compliant device, and bounded fresh posture
allow if {
  input.auth.aal >= 3
  "fido2" in input.auth.amr
  input.session.revoked_via_caep == false

  input.device.managed == true
  input.device.disk_encrypted == true
  input.device.edr_healthy == true

  # Posture telemetry must not be in the future and must be fresher than 5 minutes (300s)
  posture_age := input.now_epoch - input.device.posture_checked_epoch
  posture_age >= 0
  posture_age <= 300
  input.resource.tier <= input.auth.max_allowed_tier
}`,
        annotation:
          "Enforces default-deny until AAL3 FIDO2 assurance, explicit fail-closed CAEP status (`== false`), device encryption/EDR compliance, and bounded non-future 5-minute posture freshness all pass.",
      },
      walkthrough: [
        "Place an inline Policy Enforcement Point (Envoy `ext_authz` or identity-aware proxy) with fail-closed defaults in front of every sensitive service.",
        "Feed live AAL/AMR claims, mTLS-bound MDM/EDR posture assertions, and CAEP revocation state into a local OPA Policy Decision Point sidecar.",
        "Write fail-closed Rego predicates (`== false` instead of `not` on missing revocation flags, plus `0 <= posture_age <= 300` bounds to block future-timestamp spoofing).",
        "Unit-test every deny branch with `opa test` and monitor PDP decision logs and CAEP stream latency for continuous enforcement.",
      ],
    },
    caveats: [
      {
        title: "Stale Posture Caches Mask Compromises",
        detail:
          "Evaluating MDM or EDR status cached hours earlier allows compromised or tampered endpoints to retain access; enforce strict freshness timestamps.",
      },
      {
        title: "Fail-Open PEP Misconfiguration",
        detail:
          "Configuring Envoy or API gateways to fail open when the OPA PDP times out allows attackers to bypass Zero Trust checks via availability stress.",
      },
      {
        title: "Inline PDP Latency Budgets",
        detail:
          "Remote synchronous policy calls on every HTTP request add tail latency; colocate OPA sidecars with locally synced posture/CAEP caches and strict timeouts.",
      },
    ],
    edgeCases: [
      {
        title: "Break-Glass Access During PDP/IdP Outage",
        scenario:
          "Total dependency on cloud IdP or posture APIs can lock out incident responders during a control-plane outage.",
        mitigation:
          "Provision out-of-band hardware-key break-glass accounts with local fallback verification and immediate SOC paging.",
      },
      {
        title: "Stale Device Posture Assertion Replay",
        scenario:
          "Replaying an older signed posture payload from before EDR was disabled fools stateless PEPs lacking timestamps.",
        mitigation:
          "Bind posture assertions to the endpoint's mTLS device certificate and enforce a sub-5-minute posture_checked_epoch window.",
      },
      {
        title: "Workload vs. Human Endpoint Policy Mismatch",
        scenario:
          "Applying human MDM and disk-encryption rules to Kubernetes pods or CI runners breaks automation or forces blanket policy exemptions.",
        mitigation:
          "Evaluate non-human workloads via SPIFFE/SVID attestation policies rather than human endpoint posture checks.",
      },
    ],
    detection: [
      {
        source: "OPA PDP Decision Logs",
        signal:
          "Sudden spikes in denials for stale or future-dated `posture_checked_epoch`, missing CAEP fields, or AAL downgrades on privileged routes.",
      },
      {
        source: "Inline PEP / Envoy ext_authz Telemetry",
        signal:
          "PDP timeout error spikes or config-drift alerts whenever `failure_mode_allow` deviates from `false` (fail-closed).",
      },
      {
        source: "CAEP / SSF Receiver & Break-Glass Logs",
        signal:
          "Shared Signals feed disconnects or lag exceeding 60 seconds, plus immediate critical alerts on any break-glass override use.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Author and unit-test an OPA Rego Zero Trust policy wired behind Envoy ext_authz, verifying denial on stale posture, weak MFA, or CAEP revocation.",
      tools: [
        "Open Policy Agent (OPA)",
        "Envoy Proxy (ext_authz)",
        "Conftest / opa test",
        "OpenID Shared Signals (SSF) sandbox",
      ],
      verificationSteps: [
        "Run `opa test` against valid AAL3 + fresh EDR + `revoked_via_caep: false` inputs and verify `allow` evaluates to `true`.",
        "Set `posture_checked_epoch` older than 300 seconds or in the future (`> now_epoch`) and confirm OPA denies the request.",
        "Omit `revoked_via_caep` entirely and confirm the explicit `== false` rule fails closed.",
        "Set `revoked_via_caep` to `true` mid-session in a local Envoy + OPA stack and confirm immediate HTTP 403 enforcement.",
      ],
    },
    relatedIds: [51, 62, 65, 66],
  },
];
