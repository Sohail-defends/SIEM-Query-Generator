import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox, filedialog
from datetime import datetime, timedelta, timezone
import json
import re

# SOC Investigation Builder
# Query templates are generated locally and are NOT executed.
# Verify indexes, tables, field names, event sources, and syntax against your SIEM.

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG = "#0d1117"
CARD = "#161b22"
ACCENT = "#58a6ff"
GREEN = "#238636"
GREEN_HOVER = "#2ea043"
QUERY_BG = "#0b1b13"
QUERY_COLOR = "#7ee787"
TEXT = "#c9d1d9"
MUTED = "#8b949e"
BORDER = "#30363d"
ERROR = "#ff6b6b"

DISPLAY_TIME_FORMAT = "%Y-%m-%d %H:%M"


INVESTIGATIONS = {
    "Brute-Force Attack": {
        "description": "Find repeated failed logins, identify source IPs and users, then check whether a successful login followed.",
        "fields": [("Username", "username"), ("Source IP", "src_ip"), ("Host", "host")],
        "steps": [("Find failed logins", "failed_login"), ("Identify targeted accounts", "targeted_users"), ("Find source IPs", "source_ips"), ("Check successful logins", "successful_login"), ("Check success after failures", "success_after_failure"), ("Check account lockouts", "account_lockout")]
    },
    "Compromised Account": {
        "description": "Review sign-in history and account activity for signs that an account was taken over.",
        "fields": [("Username", "username"), ("Source IP", "src_ip"), ("Host", "host")],
        "steps": [("Review login history", "login_history"), ("Find unusual login locations", "login_locations"), ("Check MFA activity", "mfa"), ("Review account changes", "account_changes"), ("Check affected hosts", "affected_hosts")]
    },
    "Phishing Email": {
        "description": "Trace a suspicious email, its sender and recipients, and investigate URL or attachment activity.",
        "fields": [("Sender", "sender"), ("Recipient", "recipient"), ("Subject", "subject"), ("URL/domain", "domain")],
        "steps": [("Search by sender", "email_sender"), ("Find matching messages", "email_message"), ("Identify recipients", "email_recipients"), ("Check URL activity", "url_activity"), ("Review related endpoint activity", "endpoint")]
    },
    "Malicious PowerShell": {
        "description": "Look for suspicious PowerShell execution, encoded commands and related process activity.",
        "fields": [("Username", "username"), ("Host", "host"), ("Process/command", "process")],
        "steps": [("Find PowerShell executions", "powershell"), ("Search suspicious commands", "suspicious_commands"), ("Find encoded commands", "encoded_commands"), ("Review process tree", "process_tree"), ("Review script block logs", "script_blocks")]
    },
    "Malware Infection": {
        "description": "Search endpoint detections, file hashes and process activity around a suspected infection.",
        "fields": [("Host", "host"), ("File hash", "hash"), ("File name", "filename")],
        "steps": [("Find endpoint alerts", "security_alerts"), ("Search file hash", "file_hash"), ("Review process activity", "process_tree"), ("Check affected hosts", "affected_hosts"), ("Build event timeline", "timeline")]
    },
    "Suspicious DNS Traffic": {
        "description": "Identify unusual DNS lookups, rare domains, NXDOMAIN responses and high query frequency.",
        "fields": [("Domain", "domain"), ("Host", "host"), ("Source IP", "src_ip")],
        "steps": [("Search DNS queries", "dns"), ("Find top queried domains", "top_domains"), ("Find NXDOMAIN responses", "nxdomain"), ("Check DNS query frequency", "dns_frequency")]
    },
    "Command-and-Control Activity": {
        "description": "Investigate repeated outbound connections and suspicious destination infrastructure.",
        "fields": [("Destination IP", "dest_ip"), ("Domain", "domain"), ("Host", "host")],
        "steps": [("Review outbound network traffic", "network"), ("Find repeated connections", "connection_frequency"), ("Identify destinations", "destinations"), ("Correlate endpoint activity", "endpoint")]
    },
    "Lateral Movement": {
        "description": "Look for remote logons, SMB/RDP use and remote execution between internal systems.",
        "fields": [("Username", "username"), ("Source IP", "src_ip"), ("Host", "host")],
        "steps": [("Find remote logins", "remote_logins"), ("Review SMB activity", "smb"), ("Review RDP activity", "rdp"), ("Find remote execution", "remote_execution"), ("Build host timeline", "timeline")]
    },
    "Privilege Escalation": {
        "description": "Check privileged logons, group membership changes and privilege-related events.",
        "fields": [("Username", "username"), ("Host", "host")],
        "steps": [("Find privileged logins", "privileged_logins"), ("Review group changes", "group_changes"), ("Find privilege events", "privilege_events"), ("Review account changes", "account_changes")]
    },
    "Data Exfiltration": {
        "description": "Look for unusual outbound data volume, uploads and removable-media activity.",
        "fields": [("Username", "username"), ("Host", "host"), ("Destination IP", "dest_ip")],
        "steps": [("Find high outbound volume", "outbound_volume"), ("Review web uploads", "web_uploads"), ("Check USB activity", "usb"), ("Build activity timeline", "timeline")]
    },
    "Ransomware Activity": {
        "description": "Look for mass file changes, ransom-note creation and backup-related activity.",
        "fields": [("Host", "host"), ("Username", "username"), ("File path", "filepath")],
        "steps": [("Find mass file changes", "mass_file_changes"), ("Search ransom-note files", "ransom_notes"), ("Review backup activity", "backup"), ("Review suspicious processes", "process_tree"), ("Find endpoint alerts", "security_alerts")]
    },
    "Suspicious Login Activity": {
        "description": "Investigate unusual sign-in times, source addresses and password changes.",
        "fields": [("Username", "username"), ("Source IP", "src_ip"), ("Host", "host")],
        "steps": [("Review login history", "login_history"), ("Check unusual login times", "login_times"), ("Review source IPs", "source_ips"), ("Check password changes", "password_changes")]
    },
    "Insider Threat": {
        "description": "Review unusual user activity, file access and data movement indicators.",
        "fields": [("Username", "username"), ("Host", "host"), ("File path", "filepath")],
        "steps": [("Review user activity", "login_history"), ("Review file activity", "file_activity"), ("Check outbound volume", "outbound_volume"), ("Check USB activity", "usb")]
    },
    "Account Creation and Modification": {
        "description": "Identify new accounts, account changes and the user or process responsible.",
        "fields": [("Target username", "username"), ("Host", "host"), ("Actor username", "actor")],
        "steps": [("Find account creation", "account_creation"), ("Review account changes", "account_changes"), ("Identify account creator", "account_creator"), ("Review group changes", "group_changes")]
    },
    "Persistence Mechanisms": {
        "description": "Search common persistence locations such as scheduled tasks, services and registry changes.",
        "fields": [("Host", "host"), ("Username", "username")],
        "steps": [("Find scheduled tasks", "scheduled_tasks"), ("Find service installations", "service_install"), ("Review registry changes", "registry"), ("Review process activity", "process_tree")]
    },
    "Suspicious Network Connections": {
        "description": "Investigate unusual ports, allowed or blocked connections and remote destinations.",
        "fields": [("Source IP", "src_ip"), ("Destination IP", "dest_ip"), ("Host", "host")],
        "steps": [("Review network connections", "network"), ("Review destination ports", "ports"), ("Find allowed firewall traffic", "firewall_allowed"), ("Find blocked firewall traffic", "firewall_blocked")]
    },
    "Web Application Attacks": {
        "description": "Look for web scanning, injection attempts and suspicious HTTP requests.",
        "fields": [("Source IP", "src_ip"), ("URL/path", "url"), ("Host", "host")],
        "steps": [("Search SQL injection indicators", "sql_injection"), ("Search XSS indicators", "xss"), ("Find web scanning", "web_scanning"), ("Review web request scope", "web_scope")]
    },
    "Vulnerability Exploitation": {
        "description": "Correlate security alerts and web or endpoint activity around suspected exploitation.",
        "fields": [("Host", "host"), ("Source IP", "src_ip"), ("CVE", "cve")],
        "steps": [("Find security alerts", "security_alerts"), ("Review web activity", "web"), ("Review endpoint activity", "endpoint"), ("Build event timeline", "timeline")]
    },
    "Data Access and File Theft": {
        "description": "Investigate sensitive file access, unusual downloads and large file transfers.",
        "fields": [("Username", "username"), ("Host", "host"), ("File path", "filepath")],
        "steps": [("Review file access", "file_activity"), ("Find web downloads", "web_downloads"), ("Check outbound volume", "outbound_volume"), ("Build activity timeline", "timeline")]
    },
    "Endpoint Security Investigation": {
        "description": "Review endpoint security alerts, processes, files and affected devices.",
        "fields": [("Host", "host"), ("Username", "username"), ("File hash", "hash")],
        "steps": [("Find endpoint alerts", "security_alerts"), ("Review process tree", "process_tree"), ("Search file hash", "file_hash"), ("Check affected hosts", "affected_hosts")]
    }
}

INTENT_INFO = {
    "failed_login": ("Failed authentication attempts", "Find repeated failed sign-ins that may indicate password guessing."),
    "targeted_users": ("Accounts receiving failures", "Identify which user accounts are being targeted."),
    "source_ips": ("Source IP addresses", "Find the systems or addresses generating the sign-in attempts."),
    "successful_login": ("Successful sign-ins", "Check whether any authentication succeeded during the investigation."),
    "success_after_failure": ("Success after repeated failures", "Look for a successful sign-in after failed attempts from the same source or account."),
    "account_lockout": ("Account lockouts", "Check whether repeated failures caused accounts to become locked."),
    "login_history": ("User sign-in history", "Build a baseline of the account's recent sign-in activity."),
    "login_locations": ("Sign-in locations", "Spot unusual source locations or addresses."),
    "mfa": ("MFA activity", "Review multi-factor authentication events for unexpected approvals or failures."),
    "account_changes": ("Account changes", "Find changes to account properties or permissions."),
    "affected_hosts": ("Affected endpoints", "Identify endpoints associated with the account or indicator."),
    "email_sender": ("Email sender", "Find messages associated with the supplied sender address."),
    "email_message": ("Email subject or message", "Locate the message using its subject or message identifier."),
    "email_recipients": ("Email recipients", "Identify users who received the suspicious message."),
    "url_activity": ("URL activity", "Check whether users or endpoints accessed the supplied URL or domain."),
    "endpoint": ("Related endpoint events", "Correlate the investigation with endpoint activity."),
    "powershell": ("PowerShell execution", "Find PowerShell process execution on endpoints."),
    "suspicious_commands": ("Suspicious command patterns", "Search command lines for common suspicious PowerShell behaviours."),
    "encoded_commands": ("Encoded PowerShell", "Find encoded-command usage that may hide command content."),
    "process_tree": ("Process relationships", "Review parent and child process activity around the event."),
    "script_blocks": ("PowerShell script blocks", "Review script-block logging for commands executed by PowerShell."),
    "security_alerts": ("Security alerts", "Find endpoint or SIEM detections related to the investigation."),
    "file_hash": ("File hash", "Search telemetry for the supplied file hash."),
    "dns": ("DNS queries", "Find DNS requests and their associated clients."),
    "top_domains": ("Frequently queried domains", "Identify domains with unusually high query counts."),
    "nxdomain": ("Failed DNS lookups", "Find NXDOMAIN responses, which can reveal mistyped or suspicious domains."),
    "dns_frequency": ("DNS query frequency", "Identify hosts making unusually frequent DNS requests."),
    "network": ("Network traffic", "Review network connection events in the selected time range."),
    "connection_frequency": ("Repeated connections", "Find destinations receiving frequent connections."),
    "destinations": ("Destination addresses", "Identify remote IPs or domains contacted by the host."),
    "remote_logins": ("Remote logons", "Find remote authentication events that may indicate lateral movement."),
    "smb": ("SMB activity", "Review file-sharing connections between systems."),
    "rdp": ("RDP activity", "Review Remote Desktop connections."),
    "remote_execution": ("Remote execution", "Search for tools or events associated with remote command execution."),
    "privileged_logins": ("Privileged logons", "Identify logons using privileged accounts."),
    "group_changes": ("Group membership changes", "Find additions or removals from security groups."),
    "privilege_events": ("Privilege-related events", "Review events that indicate elevated privileges were used."),
    "account_creation": ("New account creation", "Find newly created user accounts."),
    "account_creator": ("Account creator", "Identify the account or actor that created the target account."),
    "outbound_volume": ("Outbound data volume", "Find unusually large outbound transfers."),
    "web_uploads": ("Web uploads", "Review upload activity that could indicate data leaving the environment."),
    "usb": ("USB device activity", "Review removable-media connection and file-copy events."),
    "mass_file_changes": ("Mass file changes", "Find rapid or large numbers of file modifications."),
    "ransom_notes": ("Ransom-note indicators", "Search file events for common ransom-note names or extensions."),
    "backup": ("Backup activity", "Review backup deletion, modification or service activity."),
    "login_times": ("Login timing", "Identify sign-ins outside expected working hours."),
    "password_changes": ("Password changes", "Find password-change and reset events."),
    "scheduled_tasks": ("Scheduled task creation", "Find newly registered scheduled tasks."),
    "service_install": ("Service installation", "Find newly installed services that may provide persistence."),
    "registry": ("Registry changes", "Review registry modifications associated with persistence."),
    "ports": ("Destination ports", "Identify unusual or unexpected network ports."),
    "firewall_allowed": ("Allowed firewall traffic", "Review connections permitted by firewall policy."),
    "firewall_blocked": ("Blocked firewall traffic", "Review connections denied by firewall policy."),
    "sql_injection": ("SQL injection patterns", "Search web requests for common SQL injection indicators."),
    "xss": ("Cross-site scripting patterns", "Search web requests for common XSS indicators."),
    "web_scanning": ("Web scanning", "Find repeated requests or paths associated with web vulnerability scanning."),
    "web_scope": ("Web request scope", "Review web requests for the affected application or host."),
    "web": ("Web activity", "Review HTTP activity associated with the affected system."),
    "file_activity": ("File activity", "Review file creation, modification, access and deletion events."),
    "web_downloads": ("Web downloads", "Find downloads that may be related to data theft or malware delivery."),
    "timeline": ("Event timeline", "Place related events in time order to understand what happened.")
}

FIELD_MAPS = {
    "Splunk SPL": {"time":"_time", "username":"user", "src_ip":"src_ip", "dest_ip":"dest_ip", "host":"host", "domain":"query", "sender":"sender", "recipient":"recipient", "subject":"subject", "url":"url", "process":"process_name", "hash":"file_hash", "filename":"file_name", "filepath":"file_path", "actor":"src_user", "cve":"cve"},
    "Microsoft Sentinel KQL": {"time":"TimeGenerated", "username":"AccountName", "src_ip":"IpAddress", "dest_ip":"DestinationIp", "host":"Computer", "domain":"Name", "sender":"SenderFromAddress", "recipient":"RecipientEmailAddress", "subject":"Subject", "url":"Url", "process":"ProcessCommandLine", "hash":"SHA256", "filename":"FileName", "filepath":"FolderPath", "actor":"InitiatingProcessAccountName", "cve":"CVE"},
    "Elastic ES|QL": {"time":"@timestamp", "username":"user.name", "src_ip":"source.ip", "dest_ip":"destination.ip", "host":"host.name", "domain":"dns.question.name", "sender":"email.from.address", "recipient":"email.to.address", "subject":"email.subject", "url":"url.original", "process":"process.command_line", "hash":"file.hash.sha256", "filename":"file.name", "filepath":"file.path", "actor":"user.name", "cve":"vulnerability.id"},
    "Elasticsearch Query DSL": {"time":"@timestamp", "username":"user.name", "src_ip":"source.ip", "dest_ip":"destination.ip", "host":"host.name", "domain":"dns.question.name", "sender":"email.from.address", "recipient":"email.to.address", "subject":"email.subject", "url":"url.original", "process":"process.command_line", "hash":"file.hash.sha256", "filename":"file.name", "filepath":"file.path", "actor":"user.name", "cve":"vulnerability.id"},
    "Kibana KQL": {"time":"@timestamp", "username":"user.name", "src_ip":"source.ip", "dest_ip":"destination.ip", "host":"host.name", "domain":"dns.question.name", "sender":"email.from.address", "recipient":"email.to.address", "subject":"email.subject", "url":"url.original", "process":"process.command_line", "hash":"file.hash.sha256", "filename":"file.name", "filepath":"file.path", "actor":"user.name", "cve":"vulnerability.id"}
}

EVENT_IDS = {"failed_login":"4625", "successful_login":"4624", "account_lockout":"4740", "account_creation":"4720", "group_changes":"4732", "service_install":"7045", "scheduled_tasks":"4698"}


def safe(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def parse_time_range(value):
    value = value.strip()
    if not value or value.lower() in ("all time", "all"):
        return None
    m = re.fullmatch(r"(\d+)\s*(m|h|d)", value.lower())
    if m:
        amount = int(m.group(1))
        unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
        return datetime.now(timezone.utc) - timedelta(**{unit: amount})
    return None


def parse_custom_time_range(start_text, end_text):
    """Parse analyst-entered times without assuming a country or timezone."""
    start_text = start_text.strip()
    end_text = end_text.strip()

    if not start_text and not end_text:
        return None, None
    if not start_text or not end_text:
        raise ValueError("Enter BOTH the custom start and custom end date/time.")

    try:
        start_value = datetime.strptime(start_text, DISPLAY_TIME_FORMAT)
        end_value = datetime.strptime(end_text, DISPLAY_TIME_FORMAT)
    except ValueError:
        raise ValueError("Use this format for both fields: YYYY-MM-DD HH:MM (example: 2026-11-29 08:00).")

    if end_value <= start_value:
        raise ValueError("Custom end date/time must be later than custom start date/time.")

    return start_value, end_value


def iso_utc(value):
    # Keep the analyst's entered clock time; do not apply a timezone conversion.
    return value.strftime("%Y-%m-%dT%H:%M:%S")


def build_query(platform, intent, values, time_range, index, custom_start=None, custom_end=None, mapping_override=None):
    mapping = mapping_override or FIELD_MAPS[platform]
    info = INTENT_INFO.get(intent, (intent.replace("_", " ").title(), "Review related events."))
    field_terms = []
    for key, val in values.items():
        if val.strip() and key in mapping:
            field_terms.append((mapping[key], val.strip()))

    # A complete custom range takes priority over the relative range.
    start = None if custom_start and custom_end else parse_time_range(time_range)
    start_iso = iso_utc(custom_start) if custom_start else None
    end_iso = iso_utc(custom_end) if custom_end else None

    if platform == "Splunk SPL":
        base = f"search index={index or 'main'}"
        terms = [f'{field}="{safe(val)}"' for field, val in field_terms]
        if intent == "failed_login":
            terms.append('(EventCode=4625 OR EventID=4625)')
        elif intent == "successful_login":
            terms.append('(EventCode=4624 OR EventID=4624)')
        elif intent == "account_lockout":
            terms.append('(EventCode=4740 OR EventID=4740)')
        elif intent == "account_creation":
            terms.append('(EventCode=4720 OR EventID=4720)')
        elif intent == "group_changes":
            terms.append('(EventCode=4732 OR EventID=4732)')
        elif intent == "service_install":
            terms.append('(EventCode=7045 OR EventID=7045)')
        elif intent == "scheduled_tasks":
            terms.append('(EventCode=4698 OR EventID=4698)')
        elif intent == "powershell":
            terms.append('(EventCode=4103 OR EventCode=4104 OR process_name="*powershell*")')
        elif intent == "encoded_commands":
            terms.append('(CommandLine="*-enc*" OR CommandLine="*EncodedCommand*")')
        elif intent == "nxdomain":
            terms.append('(rcode="NXDOMAIN" OR reply_code="NXDOMAIN")')
        elif intent == "sql_injection":
            terms.append('(url="*UNION*" OR url="*SELECT*" OR url="* OR 1=1*")')
        elif intent == "xss":
            terms.append('(url="*<script*" OR url="*%3Cscript*")')
        elif intent == "ransom_notes":
            terms.append('(file_name="*README*" OR file_name="*DECRYPT*" OR file_name="*RECOVER*")')
        elif intent == "mass_file_changes":
            terms.append('(action="modified" OR action="created" OR EventType="FileModified")')
        if terms:
            base += " " + " ".join(terms)
        if custom_start and custom_end:
            base += f' earliest="{start_iso}" latest="{end_iso}"'
        elif start:
            base += f' earliest="{start.strftime("%Y-%m-%dT%H:%M:%S")}"'
        return base + " | sort - _time"

    if platform == "Microsoft Sentinel KQL":
        table = "SecurityEvent"
        if intent in ("dns", "top_domains", "nxdomain", "dns_frequency"):
            table = "DnsEvents"
        elif intent in ("email_sender", "email_message", "email_recipients", "url_activity"):
            table = "EmailEvents"
        elif intent in ("powershell", "encoded_commands", "process_tree", "suspicious_commands"):
            table = "DeviceProcessEvents"
        elif intent in ("security_alerts", "endpoint"):
            table = "AlertInfo"
        clauses = [f'{field} =~ "{safe(val)}"' for field, val in field_terms]
        if intent == "failed_login":
            clauses.append("EventID == 4625")
        elif intent == "successful_login":
            clauses.append("EventID == 4624")
        elif intent == "account_lockout":
            clauses.append("EventID == 4740")
        elif intent == "account_creation":
            clauses.append("EventID == 4720")
        elif intent == "group_changes":
            clauses.append("EventID == 4732")
        elif intent == "powershell":
            clauses.append('FileName has "powershell"')
        elif intent == "encoded_commands":
            clauses.append('ProcessCommandLine has_any ("-enc", "EncodedCommand")')
        elif intent == "nxdomain":
            clauses.append('ResponseCode == "NXDOMAIN"')
        elif intent == "sql_injection":
            clauses.append('Url has_any ("UNION", "SELECT", "1=1")')
        elif intent == "xss":
            clauses.append('Url has_any ("<script", "%3Cscript")')
        query = table
        if custom_start and custom_end:
            query += f"\n| where TimeGenerated between (datetime({start_iso}) .. datetime({end_iso}))"
        elif start:
            query += f"\n| where TimeGenerated >= datetime({iso_utc(start)})"
        if clauses:
            query += "\n| where " + " and ".join(clauses)
        return query + "\n| sort by TimeGenerated desc"

    if platform == "Elastic ES|QL":
        table = index or "logs-*"
        clauses = [f'{field} == "{safe(val)}"' for field, val in field_terms]
        if intent == "failed_login":
            clauses.append('event.code == "4625"')
        elif intent == "successful_login":
            clauses.append('event.code == "4624"')
        elif intent == "account_lockout":
            clauses.append('event.code == "4740"')
        elif intent == "powershell":
            clauses.append('process.name == "powershell.exe"')
        elif intent == "encoded_commands":
            clauses.append('process.command_line LIKE "*-enc*"')
        query = f"FROM {table}"
        if custom_start and custom_end:
            clauses.append(f'`@timestamp` >= "{start_iso}" AND `@timestamp` <= "{end_iso}"')
        elif start:
            clauses.append(f'`@timestamp` >= "{iso_utc(start)}"')
        if clauses:
            query += "\n| WHERE " + " AND ".join(clauses)
        return query + "\n| SORT `@timestamp` DESC\n| LIMIT 500"

    if platform == "Elasticsearch Query DSL":
        must = [{"match": {field: val}} for field, val in field_terms]
        if intent == "failed_login":
            must.append({"term": {"event.code": "4625"}})
        elif intent == "successful_login":
            must.append({"term": {"event.code": "4624"}})
        elif intent == "account_lockout":
            must.append({"term": {"event.code": "4740"}})
        elif intent == "powershell":
            must.append({"wildcard": {"process.name": "*powershell*"}})
        range_filter = {}
        if custom_start and custom_end:
            range_filter = {"gte": start_iso, "lte": end_iso}
        elif start:
            range_filter = {"gte": iso_utc(start)}
        filters = list(must)
        if range_filter:
            filters.append({"range": {"@timestamp": range_filter}})
        body = {"size": 500, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"filter": filters}}}
        return f"GET {index or 'logs-*'}/_search\n" + json.dumps(body, indent=2)

    # Kibana KQL has no native date-range syntax. Apply the same range
    # using Kibana's global time picker; the range is recorded in the report.
    clauses = [f'{field}: "{safe(val)}"' for field, val in field_terms]
    if intent == "failed_login":
        clauses.append('event.code: "4625"')
    elif intent == "successful_login":
        clauses.append('event.code: "4624"')
    elif intent == "account_lockout":
        clauses.append('event.code: "4740"')
    elif intent == "powershell":
        clauses.append('process.name: *powershell*')
    elif intent == "encoded_commands":
        clauses.append('process.command_line: *-enc*')
    elif intent == "nxdomain":
        clauses.append('dns.response_code: NXDOMAIN')
    elif intent == "sql_injection":
        clauses.append('url.original: (*UNION* or *SELECT* or *1=1*)')
    elif intent == "xss":
        clauses.append('url.original: (*<script* or *%3Cscript*)')
    return " and ".join(clauses) if clauses else "*"


class SIEMQueryAssistant(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SOC Investigation Builder")
        self.geometry("1180x930")
        self.minsize(900, 680)
        self.configure(fg_color=BG)

        self.platform = tk.StringVar(value="Splunk SPL")
        self.investigation = tk.StringVar(value="Brute-Force Attack")
        self.time_range = tk.StringVar(value="24h")
        self.index = tk.StringVar(value="windows")
        self.custom_start = tk.StringVar()
        self.custom_end = tk.StringVar()

        self.step_vars = []
        self.field_vars = {}
        self.mapping_vars = {}
        self.build_ui()
        self.load_investigation()
        self.refresh_queries()

    def card(self, parent, title):
        frame = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER)
        frame.pack(fill="x", padx=18, pady=8)
        ctk.CTkLabel(frame, text=title, text_color=TEXT, font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=16, pady=(12, 8))
        return frame

    def build_ui(self):
        header = ctk.CTkFrame(self, fg_color=BG)
        header.pack(fill="x", padx=22, pady=(16, 4))
        ctk.CTkLabel(header, text="SOC Investigation Builder", font=ctk.CTkFont(size=26, weight="bold"), text_color=TEXT).pack(anchor="w")
        ctk.CTkLabel(header, text="Multi-platform SIEM query generation • Queries are generated locally and are not executed.", text_color=MUTED).pack(anchor="w", pady=(2, 0))

        self.scroll = ctk.CTkScrollableFrame(self, fg_color=BG)
        self.scroll.pack(fill="both", expand=True, padx=4, pady=4)

        c = self.card(self.scroll, "1. SIEM platform")
        ctk.CTkOptionMenu(c, variable=self.platform, values=list(FIELD_MAPS), command=self.on_platform_change, width=280).pack(anchor="w", padx=16, pady=(0, 12))

        c = self.card(self.scroll, "2. Investigation")
        ctk.CTkOptionMenu(c, variable=self.investigation, values=list(INVESTIGATIONS), command=lambda _: self.load_investigation(), width=330).pack(anchor="w", padx=16, pady=(0, 8))
        self.description = ctk.CTkLabel(c, text="", text_color=MUTED, wraplength=1000, justify="left")
        self.description.pack(anchor="w", padx=16, pady=(0, 12))

        c = self.card(self.scroll, "3. Search settings")
        row = ctk.CTkFrame(c, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=(0, 8))
        ctk.CTkLabel(row, text="Relative time range:", text_color=TEXT).pack(side="left", padx=4)
        ctk.CTkEntry(row, textvariable=self.time_range, width=120, placeholder_text="24h / 7d / all").pack(side="left", padx=6)
        ctk.CTkLabel(row, text="Index / table:", text_color=TEXT).pack(side="left", padx=(18, 4))
        ctk.CTkEntry(row, textvariable=self.index, width=180).pack(side="left", padx=6)

        ctk.CTkLabel(c, text="Use 30m, 24h, 7d, 30d, or all time. If both custom fields are filled, the custom range takes priority.", text_color=MUTED, wraplength=1000, justify="left").pack(anchor="w", padx=16, pady=(0, 8))

        custom = ctk.CTkFrame(c, fg_color="#111820", corner_radius=10, border_width=1, border_color=BORDER)
        custom.pack(fill="x", padx=14, pady=(0, 12))
        ctk.CTkLabel(custom, text="Custom Time Frame", text_color=ACCENT, font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, columnspan=2, sticky="w", padx=10, pady=(10, 4))
        ctk.CTkLabel(custom, text="Start date & time", text_color=TEXT).grid(row=1, column=0, sticky="w", padx=10, pady=(4, 2))
        ctk.CTkLabel(custom, text="End date & time", text_color=TEXT).grid(row=1, column=1, sticky="w", padx=10, pady=(4, 2))
        ctk.CTkEntry(custom, textvariable=self.custom_start, width=250, placeholder_text="2026-11-29 08:00").grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 8))
        ctk.CTkEntry(custom, textvariable=self.custom_end, width=250, placeholder_text="2026-11-30 18:00").grid(row=2, column=1, sticky="ew", padx=10, pady=(0, 8))
        ctk.CTkLabel(custom, text="Format: YYYY-MM-DD HH:MM  |  Enter times in your SIEM time zone. Fill BOTH fields, or leave BOTH empty to use the relative range.", text_color=MUTED).grid(row=3, column=0, columnspan=2, sticky="w", padx=10, pady=(0, 10))
        custom.grid_columnconfigure(0, weight=1)
        custom.grid_columnconfigure(1, weight=1)

        c = self.card(self.scroll, "4. Optional investigation values")
        self.fields_frame = ctk.CTkFrame(c, fg_color="transparent")
        self.fields_frame.pack(fill="x", padx=12, pady=(0, 12))

        c = self.card(self.scroll, "5. Investigation steps")
        buttons = ctk.CTkFrame(c, fg_color="transparent")
        buttons.pack(fill="x", padx=12, pady=(0, 6))
        ctk.CTkButton(buttons, text="Select All", width=100, command=self.select_all).pack(side="left", padx=4)
        ctk.CTkButton(buttons, text="Deselect All", width=110, fg_color="#30363d", hover_color="#484f58", command=self.deselect_all).pack(side="left", padx=4)
        self.steps_frame = ctk.CTkFrame(c, fg_color="transparent")
        self.steps_frame.pack(fill="x", padx=12, pady=(0, 12))

        # Query output intentionally appears before field mapping.
        self.output_card = self.card(self.scroll, "6. Generated investigation queries")
        actionrow = ctk.CTkFrame(self.output_card, fg_color="transparent")
        actionrow.pack(fill="x", padx=12, pady=(0, 8))
        ctk.CTkButton(actionrow, text="Generate Selected Queries", command=self.refresh_queries).pack(side="left", padx=4)
        ctk.CTkButton(actionrow, text="Generate Complete Investigation", command=self.select_all).pack(side="left", padx=4)
        ctk.CTkButton(actionrow, text="Copy All", fg_color=GREEN, hover_color=GREEN_HOVER, command=self.copy_all).pack(side="left", padx=4)
        ctk.CTkButton(actionrow, text="Export .txt", fg_color="#30363d", hover_color="#484f58", command=self.export).pack(side="left", padx=4)
        self.output_frame = ctk.CTkFrame(self.output_card, fg_color="transparent")
        self.output_frame.pack(fill="x", padx=12, pady=(0, 14))

        c = self.card(self.scroll, "7. Field mapping")
        ctk.CTkLabel(c, text="Default field names differ between SIEM products and data sources. Edit a field in your SIEM mapping before relying on the generated query.", text_color=MUTED, wraplength=1000, justify="left").pack(anchor="w", padx=16, pady=(0, 8))
        self.mapping_frame = ctk.CTkFrame(c, fg_color="transparent")
        self.mapping_frame.pack(fill="x", padx=12, pady=(0, 12))
        ctk.CTkButton(c, text="Restore platform defaults", command=self.restore_mapping, width=190).pack(anchor="w", padx=16, pady=(0, 12))

        ctk.CTkLabel(self, text="Engineered by Sohail Khan | SOC Analyst | SK", text_color=MUTED).pack(pady=(2, 10))

    def on_platform_change(self, _=None):
        self.build_mapping()
        self.refresh_queries()

    def load_investigation(self):
        data = INVESTIGATIONS[self.investigation.get()]
        self.description.configure(text=data["description"])
        for widget in self.fields_frame.winfo_children():
            widget.destroy()
        self.field_vars = {}
        for i, (label, key) in enumerate(data["fields"]):
            r, col = divmod(i, 3)
            ctk.CTkLabel(self.fields_frame, text=label, text_color=TEXT).grid(row=r * 2, column=col, sticky="w", padx=8, pady=(6, 2))
            var = tk.StringVar()
            self.field_vars[key] = var
            ctk.CTkEntry(self.fields_frame, textvariable=var, width=260, placeholder_text=f"Optional {label}").grid(row=r * 2 + 1, column=col, sticky="ew", padx=8, pady=(0, 6))
        for widget in self.steps_frame.winfo_children():
            widget.destroy()
        self.step_vars = []
        for label, intent in data["steps"]:
            var = tk.BooleanVar(value=True)
            cb = ctk.CTkCheckBox(self.steps_frame, text=label, variable=var, text_color=TEXT, command=self.refresh_queries)
            cb.pack(anchor="w", padx=8, pady=4)
            self.step_vars.append((label, intent, var))
        self.build_mapping()
        self.refresh_queries()

    def build_mapping(self):
        for widget in self.mapping_frame.winfo_children():
            widget.destroy()
        self.mapping_vars = {}
        mapping = FIELD_MAPS[self.platform.get()]
        for i, (key, default) in enumerate(mapping.items()):
            row, col = divmod(i, 3)
            ctk.CTkLabel(self.mapping_frame, text=key, text_color=MUTED).grid(row=row * 2, column=col, sticky="w", padx=8, pady=(4, 1))
            var = tk.StringVar(value=default)
            self.mapping_vars[key] = var
            ctk.CTkEntry(self.mapping_frame, textvariable=var, width=260).grid(row=row * 2 + 1, column=col, sticky="ew", padx=8, pady=(0, 5))

    def restore_mapping(self):
        self.build_mapping()
        self.refresh_queries()

    def current_mapping(self):
        result = dict(FIELD_MAPS[self.platform.get()])
        for key, var in getattr(self, "mapping_vars", {}).items():
            result[key] = var.get().strip() or result[key]
        return result

    def get_custom_range_or_warn(self):
        try:
            return parse_custom_time_range(self.custom_start.get(), self.custom_end.get())
        except ValueError as exc:
            messagebox.showerror("Invalid custom time frame", str(exc))
            return "INVALID", "INVALID"

    def select_all(self):
        for _, _, var in self.step_vars:
            var.set(True)
        self.refresh_queries()

    def deselect_all(self):
        for _, _, var in self.step_vars:
            var.set(False)
        self.refresh_queries()

    def selected_time_description(self, custom_start, custom_end):
        if custom_start and custom_end:
            entered_start = custom_start.strftime(DISPLAY_TIME_FORMAT)
            entered_end = custom_end.strftime(DISPLAY_TIME_FORMAT)
            return f"Custom time frame: {entered_start} to {entered_end}"
        return f"Relative range: {self.time_range.get()}"

    def make_query(self, intent, custom_start, custom_end):
        return build_query(
            self.platform.get(),
            intent,
            {k: v.get() for k, v in self.field_vars.items()},
            self.time_range.get(),
            self.index.get().strip(),
            custom_start,
            custom_end,
            self.current_mapping()
        )

    def refresh_queries(self):
        if not hasattr(self, "output_frame") or not hasattr(self, "step_vars"):
            return
        for widget in self.output_frame.winfo_children():
            widget.destroy()

        selected = [(label, intent) for label, intent, var in self.step_vars if var.get()]
        if not selected:
            ctk.CTkLabel(self.output_frame, text="No investigation steps selected. Select one or more steps to display queries.", text_color=MUTED).pack(anchor="w", padx=8, pady=12)
            return

        custom_start, custom_end = self.get_custom_range_or_warn()
        if custom_start == "INVALID":
            ctk.CTkLabel(self.output_frame, text="Fix the custom start/end date and time above to generate queries.", text_color=ERROR).pack(anchor="w", padx=8, pady=12)
            return

        platform = self.platform.get()
        for number, (label, intent) in enumerate(selected, 1):
            _, purpose = INTENT_INFO.get(intent, (label, "Review related events."))
            card = ctk.CTkFrame(self.output_frame, fg_color="#111820", corner_radius=10, border_width=1, border_color=BORDER)
            card.pack(fill="x", padx=4, pady=7)
            ctk.CTkLabel(card, text=f"{number}. {label}", text_color=TEXT, font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=12, pady=(10, 2))
            ctk.CTkLabel(card, text=f"PURPOSE: {purpose}", text_color=MUTED, wraplength=1000, justify="left").pack(anchor="w", padx=12, pady=(0, 8))

            query = self.make_query(intent, custom_start, custom_end)
            box = ctk.CTkTextbox(card, height=min(190, max(70, query.count("\n") * 22 + 48)), fg_color=QUERY_BG, text_color=QUERY_COLOR, border_width=1, border_color="#245c37", font=ctk.CTkFont(family="Consolas", size=12), wrap="none")
            box.pack(fill="x", padx=10, pady=(0, 8))
            box.insert("1.0", query)
            box.configure(state="disabled")
            ctk.CTkButton(card, text="Copy this query", width=125, height=28, command=lambda q=query: self.clipboard_copy(q)).pack(anchor="e", padx=10, pady=(0, 10))

        if platform == "Kibana KQL" and custom_start and custom_end:
            ctk.CTkLabel(
                self.output_frame,
                text="Kibana KQL note: KQL itself cannot encode an absolute date range. Set the Kibana global time picker to the custom start and end shown above.",
                text_color=ACCENT, wraplength=1000, justify="left"
            ).pack(anchor="w", padx=8, pady=(4, 12))

    def all_query_text(self):
        selected = [(label, intent) for label, intent, var in self.step_vars if var.get()]
        if not selected:
            return ""

        custom_start, custom_end = self.get_custom_range_or_warn()
        if custom_start == "INVALID":
            return ""

        platform = self.platform.get()
        time_description = self.selected_time_description(custom_start, custom_end)
        parts = [
            "SOC INVESTIGATION BUILDER",
            f"SIEM: {platform}",
            f"Investigation: {self.investigation.get()}",
            time_description,
            "Custom times are used exactly as entered; confirm they match the SIEM time zone.",
            ""
        ]
        if platform == "Kibana KQL" and custom_start and custom_end:
            parts.append("Kibana KQL NOTE: Apply the custom start/end using Kibana's global time picker; KQL has no native absolute date-range syntax.")
            parts.append("")

        for label, intent in selected:
            _, purpose = INTENT_INFO.get(intent, (label, "Review related events."))
            parts += [f"### {label}", f"Purpose: {purpose}", self.make_query(intent, custom_start, custom_end), ""]
        return "\n".join(parts)

    def clipboard_copy(self, text):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()

    def copy_all(self):
        content = self.all_query_text()
        if not content.strip():
            if not any(var.get() for _, _, var in self.step_vars):
                messagebox.showinfo("Nothing to copy", "Select at least one investigation step.")
            return
        self.clipboard_copy(content)
        messagebox.showinfo("Copied", "Selected investigation queries copied to clipboard.")

    def export(self):
        content = self.all_query_text()
        if not content.strip():
            if not any(var.get() for _, _, var in self.step_vars):
                messagebox.showinfo("Nothing to export", "Select at least one investigation step.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            initialfile="soc_investigation_queries.txt"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            messagebox.showinfo("Export complete", f"Saved to:\n{path}")


if __name__ == "__main__":
    app = SIEMQueryAssistant()
    app.mainloop()

