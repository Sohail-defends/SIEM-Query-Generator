"""
SOC Investigation Builder
A local query generator for Splunk SPL, Microsoft Sentinel KQL, and Elastic ES|QL.

Important:
- This application GENERATES queries. It does not connect to or execute queries in a SIEM.
- Field names and data sources vary by environment. Edit the Field Mapping tab to match
  your SIEM schema, and review the source notes before running a generated query.
- KQL defaults are Microsoft Defender / Sentinel-friendly table choices, but your
  workspace may use different tables or connectors.
"""

import json
import re
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime

try:
    import customtkinter as ctk
    USE_CTK = True
except ImportError:
    ctk = None
    USE_CTK = False

APP_TITLE = "SIEM Query Generator"

INVESTIGATIONS = {
    "Brute-Force Attack": [
        "Find failed logins", "Identify targeted accounts", "Identify source IPs",
        "Check successful logins", "Correlate successful logins after failures",
        "Check account lockouts"
    ],
    "Compromised Account": [
        "Review login history", "Find unusual login locations", "Check MFA activity",
        "Review account changes", "Identify affected hosts"
    ],
    "Phishing Email": [
        "Search by sender", "Find matching messages", "Identify recipients",
        "Check URL activity", "Review related endpoint activity"
    ],
    "Malicious PowerShell": [
        "Find PowerShell executions", "Search suspicious commands",
        "Find encoded commands", "Review process trees", "Review script-block logs"
    ],
    "Malware Infection": [
        "Find endpoint security alerts", "Search file hashes", "Review process activity",
        "Identify affected hosts", "Build an event timeline"
    ],
    "Suspicious DNS Traffic": [
        "Search DNS queries", "Find frequently queried domains",
        "Find NXDOMAIN responses", "Check DNS query frequency"
    ],
    "Command-and-Control Activity": [
        "Review outbound network traffic", "Find repeated connections",
        "Identify destination IPs and domains", "Correlate endpoint activity"
    ],
    "Lateral Movement": [
        "Find remote logins", "Review SMB activity", "Review RDP activity",
        "Find remote execution", "Build a host timeline"
    ],
    "Privilege Escalation": [
        "Find privileged logins", "Review group membership changes",
        "Find privilege-related events", "Review account changes"
    ],
    "Data Exfiltration": [
        "Find high outbound data volume", "Review web uploads",
        "Check USB activity", "Build an activity timeline"
    ],
    "Ransomware Activity": [
        "Find mass file changes", "Search ransom-note files",
        "Review backup activity", "Review suspicious processes",
        "Find endpoint security alerts"
    ],
    "Suspicious Login Activity": [
        "Review login history", "Check unusual login times",
        "Review source IP addresses", "Check password changes"
    ],
    "Insider Threat": [
        "Review user activity", "Review file activity",
        "Check outbound data volume", "Check USB activity"
    ],
    "Account Creation and Modification": [
        "Find account creation events", "Review account changes",
        "Identify the account creator", "Review group membership changes"
    ],
    "Persistence Mechanisms": [
        "Find scheduled-task creation", "Find service installations",
        "Review registry changes", "Review process activity"
    ],
    "Suspicious Network Connections": [
        "Review network connections", "Review destination ports",
        "Find allowed firewall traffic", "Find blocked firewall traffic"
    ],
    "Web Application Attacks": [
        "Search SQL injection indicators", "Search XSS indicators",
        "Find web scanning activity", "Review web request scope"
    ],
    "Vulnerability Exploitation": [
        "Find vulnerability/security alerts", "Review web activity",
        "Review endpoint activity", "Build an event timeline"
    ],
    "Data Access and File Theft": [
        "Review file access", "Find web downloads",
        "Check outbound data volume", "Build an activity timeline"
    ],
    "Endpoint Security Investigation": [
        "Find endpoint security alerts", "Review process trees",
        "Search file hashes", "Identify affected hosts"
    ],
}

DEFAULT_MAPPINGS = {
    "Splunk SPL": {
        "index": "main",
        "time": "_time", "user": "user", "src_ip": "src_ip", "dest_ip": "dest_ip",
        "host": "host", "hostname": "ComputerName", "domain": "query",
        "url": "url", "sender": "src", "recipient": "recipient", "file_hash": "file_hash",
        "process": "process_name", "command": "process", "event_id": "EventCode",
        "action": "action", "status": "status", "port": "dest_port",
        "bytes_out": "bytes_out", "file": "file_name", "parent_process": "parent_process",
        "country": "country", "app": "app", "subject": "subject", "account": "TargetUserName",
        "creator": "SubjectUserName", "group": "GroupName", "task": "TaskName",
        "service": "ServiceName", "registry": "TargetObject", "severity": "severity",
        "vendor": "vendor_product", "protocol": "protocol", "method": "http_method",
        "uri": "uri_path", "response": "status", "device": "device_name",
    },
    "Microsoft Sentinel KQL": {
        "table_override": "",
        "time": "TimeGenerated", "user": "AccountName", "src_ip": "IpAddress",
        "dest_ip": "RemoteIP", "host": "DeviceName", "hostname": "Computer",
        "domain": "Name", "url": "Url", "sender": "SenderFromAddress",
        "recipient": "RecipientEmailAddress", "file_hash": "SHA256",
        "process": "FileName", "command": "ProcessCommandLine", "event_id": "EventID",
        "action": "ActionType", "status": "ResultType", "port": "RemotePort",
        "bytes_out": "SentBytes", "file": "FileName", "parent_process": "InitiatingProcessFileName",
        "country": "Location", "app": "AppDisplayName", "subject": "Subject",
        "account": "TargetAccount", "creator": "SubjectAccount", "group": "GroupName",
        "task": "TaskName", "service": "ServiceName", "registry": "RegistryKey",
        "severity": "AlertSeverity", "vendor": "ProductName", "protocol": "Protocol",
        "method": "RequestMethod", "uri": "RequestUri", "response": "ResponseCode",
        "device": "DeviceName",
    },
    "Elastic ES|QL": {
        "index_pattern": "logs-*",
        "time": "@timestamp", "user": "user.name", "src_ip": "source.ip",
        "dest_ip": "destination.ip", "host": "host.name", "hostname": "host.hostname",
        "domain": "dns.question.name", "url": "url.original", "sender": "email.from.address",
        "recipient": "email.to.address", "file_hash": "file.hash.sha256",
        "process": "process.name", "command": "process.command_line", "event_id": "event.code",
        "action": "event.action", "status": "event.outcome", "port": "destination.port",
        "bytes_out": "destination.bytes", "file": "file.name",
        "parent_process": "process.parent.name", "country": "source.geo.country_name",
        "app": "service.name", "subject": "email.subject", "account": "user.target.name",
        "creator": "user.name", "group": "group.name", "task": "process.name",
        "service": "service.name", "registry": "registry.path", "severity": "event.severity",
        "vendor": "observer.vendor", "protocol": "network.protocol", "method": "http.request.method",
        "uri": "url.path", "response": "http.response.status_code", "device": "host.name",
    },
}

SENTINEL_TABLES = (
    "union isfuzzy=true SecurityEvent, DeviceLogonEvents, SigninLogs, "
    "DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, "
    "DeviceEvents, EmailEvents, UrlClickEvents, DnsEvents, CommonSecurityLog, "
    "AuditLogs, AlertInfo"
)

# Fields that are matched as substrings when supplied by the user or used in predicates.
SUBSTRING_FIELDS = {"command", "uri", "file", "domain", "url"}

INPUTS = {
    "user": ("Username / account", "Account name to investigate, e.g. j.smith"),
    "src_ip": ("Source IP address", "IP address that initiated the activity"),
    "dest_ip": ("Destination IP address", "Remote destination IP address"),
    "host": ("Hostname", "Endpoint name, e.g. WS-014"),
    "domain": ("Domain", "Domain or DNS name, e.g. example.test"),
    "url": ("URL or URL fragment", "Full URL or a distinctive URL fragment"),
    "sender": ("Sender email", "Email address shown as the sender"),
    "recipient": ("Recipient email", "Mailbox that received the message"),
    "file_hash": ("File hash", "SHA256 / MD5 hash from the alert"),
    "process": ("Process name", "Executable name, e.g. powershell.exe"),
    "command": ("Command text", "Suspicious command text or encoded argument"),
    "port": ("Destination port", "Port number, e.g. 3389"),
    "country": ("Expected country / location", "Known-good location to compare against"),
    "app": ("Application name", "Application or cloud service"),
    "subject": ("Email subject", "Exact or distinctive subject text"),
    "file": ("File name / path", "File name or path fragment"),
    "account": ("Target account", "Account being created or modified"),
    "creator": ("Actor / creator account", "Account that performed the change"),
    "group": ("Group name", "Security group name"),
    "task": ("Scheduled task", "Task name or path"),
    "service": ("Service name", "Windows service name"),
    "registry": ("Registry path", "Registry key or value path"),
    "severity": ("Severity", "Alert severity, e.g. High"),
    "vendor": ("Security product", "EDR / firewall / security product"),
    "protocol": ("Protocol", "Protocol such as tcp or udp"),
    "method": ("HTTP method", "For example POST"),
    "uri": ("URI path / pattern", "Web path or path fragment"),
    "device": ("Device name", "Endpoint or device name"),
}


def _p(inputs=None, group=None, mode=None, event_codes=None, field_values=None,
       command_terms=None, process_terms=None, uri_terms=None, file_terms=None,
       text_terms=None, purpose=None, notes=None):
    return {
        "inputs": inputs or [],
        "group": group or [],
        "mode": mode or "records",
        "event_codes": event_codes or [],
        "field_values": field_values or {},
        "command_terms": command_terms or [],
        "process_terms": process_terms or [],
        "uri_terms": uri_terms or [],
        "file_terms": file_terms or [],
        "text_terms": text_terms or [],
        "purpose": purpose or "Search matching security events and return the relevant evidence.",
        "notes": notes or "Confirm that the required data source is onboarded and the mapped fields exist.",
    }


def step_profile(investigation, step):
    s = step.lower()

    # =================================================================
    # BRUTE-FORCE ATTACK
    # =================================================================
    if "failed login" in s:
        return _p(["user", "src_ip", "host"], ["user", "src_ip"], "aggregate",
                  event_codes=["4625"],
                  field_values={"status": ["failure", "failed"]},
                  purpose="Find failed authentication attempts and count them by account and source IP.",
                  notes="Event code 4625 filtered on the event_id field; status match covers identity-provider failure events too.")
    if "targeted accounts" in s:
        return _p(["src_ip"], ["user"], "aggregate",
                  event_codes=["4625"],
                  field_values={"status": ["failure", "failed"]},
                  purpose="Show which accounts were targeted by the supplied source IP; counts help identify focused attacks.")
    if "source ip" in s or "source ip addresses" in s:
        return _p(["user"], ["src_ip"], "aggregate",
                  event_codes=["4624", "4625"],
                  field_values={"action": ["login", "logon", "signin"]},
                  purpose="List source IP addresses used by the account, with event counts.")
    if "successful logins after failures" in s:
        return _p(["user", "src_ip"], ["user", "src_ip"], "correlation",
                  event_codes=["4625", "4624"],
                  purpose="Correlate failed and successful logons for the same account and source IP.",
                  notes="Requires a successful logon AFTER the first failure and flags success_after_last_failure=yes when the success came after the failure burst. Still review raw context before escalation.")
    if "successful logins" in s:
        return _p(["user", "src_ip", "host"], ["user", "src_ip", "host"], "aggregate",
                  event_codes=["4624"],
                  field_values={"status": ["success", "successful"]},
                  purpose="Find successful logons and show the account, source, and host.")
    if "lockout" in s:
        return _p(["user", "src_ip"], ["user"], "aggregate",
                  event_codes=["4740"],
                  text_terms=["lockout"],
                  purpose="Find account lockouts and identify which accounts were locked.",
                  notes="Windows 4740 filtered on event_id; 'lockout' text fallback covers non-Windows IDPs.")

    # =================================================================
    # COMPROMISED ACCOUNT
    # =================================================================
    if "login history" in s:
        return _p(["user", "src_ip", "host"], ["user", "src_ip", "host"], "records",
                  event_codes=["4624", "4625"],
                  field_values={"action": ["login", "logon", "signin"]},
                  purpose="Show authentication history for the supplied account, including source and host.")
    if "unusual login locations" in s:
        return _p(["user", "country", "src_ip"], ["user", "country", "src_ip"], "aggregate",
                  event_codes=["4624"],
                  field_values={"action": ["login", "signin"]},
                  purpose="Group the account's logins by country and source IP so unexpected locations stand out.",
                  notes="Geo-location fields require identity or enrichment data; this query does not calculate impossible travel by itself.")
    if "mfa" in s:
        return _p(["user", "app", "src_ip"], ["user", "action", "status"], "aggregate",
                  field_values={"action": ["mfa", "authentication", "challenge"]},
                  text_terms=["mfa", "multi-factor"],
                  purpose="Review MFA prompts, results, and related account activity.",
                  notes="MFA event names depend on the identity provider; adjust field_values and text_terms to match.")
    if "account changes" in s:
        return _p(["account", "creator", "user"], ["account", "creator", "action"], "records",
                  event_codes=["4720", "4722", "4724", "4725", "4726", "4738", "4740"],
                  field_values={"action": ["account", "changed", "modified", "created", "deleted"]},
                  purpose="Find account enablement, reset, creation, deletion and modification events.")
    if "affected hosts" in s:
        return _p(["user", "src_ip", "dest_ip", "domain", "file_hash", "sender"], ["host"], "aggregate",
                  purpose="Search all events matching the supplied indicator and group results by hostname to identify affected endpoints.",
                  notes="This is a pivot: the indicator filters matching activity; hostname is the result grouping. Completeness depends on onboarded logs.")

    # =================================================================
    # PHISHING EMAIL
    # =================================================================
    if "sender" in s:
        return _p(["sender", "subject"], ["sender"], "aggregate",
                  text_terms=["email", "smtp"],
                  purpose="Find email activity from the supplied sender.")
    if "matching messages" in s:
        return _p(["sender", "subject", "url"], ["sender", "recipient", "subject"], "records",
                  text_terms=["email", "smtp"],
                  purpose="Return messages matching the sender, subject, or URL clues.")
    if "recipients" in s:
        return _p(["sender", "subject"], ["recipient"], "aggregate",
                  text_terms=["email", "smtp"],
                  purpose="List recipients who received matching messages.")
    if "url activity" in s:
        return _p(["url", "domain", "user", "recipient"], ["url", "user"], "records",
                  field_values={"action": ["click", "clicked", "open", "opened"]},
                  text_terms=["url", "web"],
                  purpose="Find URL clicks or web requests related to the phishing indicator.")
    if "related endpoint" in s:
        return _p(["user", "host", "file_hash", "domain", "url"], ["host", "user", "process"], "records",
                  text_terms=["process", "network", "file"],
                  purpose="Pivot from the affected user or phishing indicator into endpoint process and network telemetry.")

    # =================================================================
    # MALICIOUS POWERSHELL
    # =================================================================
    if "powershell executions" in s:
        return _p(["user", "host", "process"], ["host", "user", "process"], "aggregate",
                  process_terms=["powershell.exe", "pwsh.exe", "powershell_ise.exe"],
                  purpose="Find PowerShell process executions and count them by host, user, and process.")
    if "suspicious commands" in s:
        return _p(["user", "host", "command"], ["host", "user", "process"], "records",
                  process_terms=["powershell.exe", "pwsh.exe", "cmd.exe"],
                  command_terms=["iex", "invoke-expression", "downloadstring", "frombase64",
                                 "bypass", "-w hidden", "-nop", "-noprofile", "encodedcommand"],
                  purpose="Search process command lines for common PowerShell abuse patterns.")
    if "encoded commands" in s:
        return _p(["user", "host"], ["host", "user", "process"], "records",
                  command_terms=["-enc", "-encodedcommand", "frombase64string", "frombase64"],
                  purpose="Find common encoded PowerShell command indicators.",
                  notes="Encoded-command strings are suspicious indicators, not automatic proof of malicious activity.")
    if "process trees" in s:
        return _p(["host", "user", "process", "command"], ["host", "process", "parent_process"], "records",
                  process_terms=["powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "rundll32.exe"],
                  purpose="Return process and parent-process evidence to reconstruct process relationships.",
                  notes="A true process tree requires process GUID / parent-process identifiers. This query shows available parent-child fields.")
    if "script-block" in s:
        return _p(["user", "host", "command"], ["host", "user"], "records",
                  event_codes=["4104"],
                  purpose="Find PowerShell script-block logging events.")

    # =================================================================
    # MALWARE INFECTION
    # =================================================================
    if "endpoint security alerts" in s or "security alerts" in s:
        return _p(["host", "user", "severity", "vendor", "file_hash"], ["host", "severity", "vendor"], "aggregate",
                  field_values={"severity": ["high", "critical", "medium"]},
                  text_terms=["alert", "detection", "threat", "malware"],
                  purpose="Find endpoint/security alerts and summarize them by host, severity, and product.")
    if "file hashes" in s:
        return _p(["file_hash", "host", "user"], ["file_hash", "host"], "aggregate",
                  text_terms=["hash", "file"],
                  purpose="Search for the supplied file hash and show where it appeared.")
    if "process activity" in s:
        return _p(["host", "user", "process", "command", "file_hash"], ["host", "user", "process"], "records",
                  purpose="Review process executions matching the supplied host, account, executable, or command.")
    if "affected hosts" in s:
        return _p(["user", "src_ip", "dest_ip", "domain", "file_hash", "sender"], ["host"], "aggregate",
                  purpose="Search all events matching the supplied indicator and group results by hostname to identify affected endpoints.",
                  notes="This is a pivot: the indicator filters matching activity; hostname is the result grouping. Completeness depends on onboarded logs.")
    if "event timeline" in s:
        return _p(["host", "user", "src_ip", "dest_ip", "file_hash", "domain"], ["time"], "timeline",
                  purpose="Build a chronological event view for the supplied host, account, or indicator.",
                  notes="A timeline is only complete for the data sources and fields available in the selected SIEM.")

    # =================================================================
    # SUSPICIOUS DNS TRAFFIC
    # =================================================================
    if "dns quer" in s:
        return _p(["domain", "host", "user", "src_ip"], ["domain", "src_ip"], "records",
                  text_terms=["dns", "query"],
                  purpose="Find DNS requests matching the domain or originating from the supplied endpoint.")
    if "frequently queried domains" in s:
        return _p(["host", "user", "src_ip"], ["domain"], "aggregate",
                  text_terms=["dns"],
                  purpose="Rank queried domains by request count to identify unusually frequent lookups.")
    if "nxdomain" in s:
        return _p(["domain", "host", "src_ip"], ["domain", "src_ip"], "aggregate",
                  field_values={"response": ["nxdomain", "nx", "3", "name_error", "servfail"]},
                  text_terms=["nxdomain", "name_error"],
                  purpose="Find failed DNS lookups and group them by domain and source.")
    if "dns query frequency" in s:
        return _p(["domain", "host", "src_ip"], ["domain", "src_ip"], "timeseries",
                  text_terms=["dns"],
                  purpose="Count DNS requests over time by domain and source to expose bursts or beacon-like patterns.")

    # =================================================================
    # COMMAND-AND-CONTROL ACTIVITY
    # =================================================================
    if "outbound network" in s:
        return _p(["host", "user", "dest_ip", "domain", "port", "protocol"], ["host", "dest_ip", "port"], "records",
                  field_values={"action": ["allow", "allowed", "accept", "outbound", "established"]},
                  text_terms=["network", "outbound"],
                  purpose="Review outbound connections from the supplied endpoint or to the supplied destination.")
    if "repeated connections" in s:
        return _p(["host", "dest_ip", "domain", "port"], ["host", "dest_ip", "port"], "aggregate",
                  field_values={"action": ["allow", "allowed", "accept", "established", "connection"]},
                  text_terms=["network", "connection"],
                  purpose="Count repeated connections by host and destination to identify recurring communication.")
    if "destination ip" in s:
        return _p(["host", "user", "domain", "dest_ip"], ["dest_ip", "port"], "aggregate",
                  field_values={"action": ["allow", "allowed", "accept", "established", "connection"]},
                  text_terms=["network", "connection"],
                  purpose="Identify remote destinations and ports contacted by the selected host or account.")
    if "correlate endpoint" in s:
        return _p(["host", "user", "dest_ip", "domain", "file_hash"], ["host", "user", "process"], "records",
                  text_terms=["process", "network"],
                  purpose="Correlate endpoint process activity with the supplied network indicator.")

    # =================================================================
    # LATERAL MOVEMENT
    # =================================================================
    if "remote logins" in s:
        return _p(["user", "host", "src_ip"], ["user", "host", "src_ip"], "aggregate",
                  event_codes=["4624"],
                  field_values={"action": ["remote", "network", "logon", "type3", "type10"]},
                  purpose="Find remote interactive/network logons and identify source-to-destination hosts.")
    if "smb activity" in s:
        return _p(["host", "user", "src_ip", "dest_ip"], ["host", "dest_ip", "user"], "aggregate",
                  event_codes=["5140", "5145"],
                  field_values={"port": ["445"]},
                  text_terms=["smb"],
                  purpose="Review SMB file-share access and network activity.")
    if "rdp activity" in s:
        return _p(["host", "user", "src_ip"], ["host", "src_ip", "user"], "aggregate",
                  event_codes=["4624"],
                  field_values={"port": ["3389"]},
                  text_terms=["rdp", "remoteinteractive", "type10"],
                  purpose="Review Remote Desktop logons and connections.")
    if "remote execution" in s:
        return _p(["host", "user", "process", "command", "dest_ip"], ["host", "user", "process"], "records",
                  process_terms=["psexec.exe", "psexesvc.exe", "wmic.exe", "winrm.exe", "sc.exe"],
                  command_terms=["psexec", "wmic", "winrm", "sc create", "sc start"],
                  purpose="Search for common remote-execution tools and related process events.")
    if "host timeline" in s:
        return _p(["host", "user", "src_ip", "dest_ip", "file_hash", "domain"], ["time"], "timeline",
                  purpose="Build a chronological host-event view for the supplied host or account.",
                  notes="A timeline is only complete for the data sources and fields available in the selected SIEM.")

    # =================================================================
    # PRIVILEGE ESCALATION
    # =================================================================
    if "privileged logins" in s:
        return _p(["user", "host", "src_ip"], ["user", "host"], "aggregate",
                  event_codes=["4672"],
                  purpose="Find logons associated with special privileges (Windows 4672).",
                  notes="Validate privileged-account lists in your environment; a username containing 'admin' is not sufficient proof.")
    if "group membership" in s:
        return _p(["user", "account", "creator", "group"], ["account", "group", "creator"], "records",
                  event_codes=["4728", "4732", "4756", "4757"],
                  purpose="Identify group membership additions or removals and the actor.")
    if "privilege-related" in s:
        return _p(["user", "host"], ["user", "action"], "aggregate",
                  event_codes=["4672", "4673", "4674"],
                  purpose="Review privilege-use events for the account.")
    if "account changes" in s:
        return _p(["account", "creator", "user"], ["account", "creator", "action"], "records",
                  event_codes=["4720", "4722", "4724", "4725", "4726", "4738", "4740"],
                  purpose="Find account enablement, reset, and modification events.")

    # =================================================================
    # DATA EXFILTRATION
    # =================================================================
    if "high outbound data" in s or "outbound data volume" in s:
        return _p(["host", "user", "dest_ip", "domain"], ["host", "user", "dest_ip"], "sum",
                  field_values={"action": ["allow", "allowed", "accept", "outbound", "established"]},
                  purpose="Sum outbound bytes by host, user, and destination to identify large transfers.",
                  notes="The bytes-out field and direction semantics must be verified for your network sensor. Splunk output coerces to numeric.")
    if "web uploads" in s:
        return _p(["host", "user", "domain", "url"], ["host", "user", "domain"], "aggregate",
                  field_values={"method": ["post", "put", "patch"]},
                  text_terms=["upload"],
                  purpose="Find likely web uploads and summarize them by user, host, and destination.")
    if "usb activity" in s:
        return _p(["host", "user", "device"], ["host", "user", "device"], "records",
                  event_codes=["2003", "2004", "2100", "2102", "6416"],
                  text_terms=["usb", "removable", "device"],
                  purpose="Find removable-media connection and usage events.")
    if "activity timeline" in s:
        return _p(["host", "user", "src_ip", "dest_ip", "file_hash", "domain"], ["time"], "timeline",
                  purpose="Build a chronological activity view for the supplied host, account, or indicator.",
                  notes="A timeline is only complete for the data sources and fields available in the selected SIEM.")

    # =================================================================
    # RANSOMWARE ACTIVITY
    # =================================================================
    if "mass file changes" in s:
        return _p(["host", "user", "file"], ["host", "user", "file"], "aggregate",
                  field_values={"action": ["create", "write", "modify", "delete", "rename", "close"]},
                  purpose="Count file modifications by host, user, and file to surface unusually high activity.")
    if "ransom-note" in s:
        return _p(["host", "file", "user"], ["host", "file"], "records",
                  file_terms=["readme", "ransom", "decrypt", "recover", "restore", "how_to", "how-to", "unlock"],
                  purpose="Search file events and names for common ransom-note terms.",
                  notes="File-name matching is case-insensitive on substring; false positives possible with legitimate README files.")
    if "backup activity" in s:
        return _p(["host", "user", "process"], ["host", "user", "process"], "records",
                  process_terms=["vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "wmic.exe"],
                  command_terms=["vssadmin", "wbadmin", "shadowcopy", "delete shadows", "bcdedit"],
                  purpose="Review backup and shadow-copy related commands or events.")
    if "suspicious processes" in s:
        return _p(["host", "user", "process", "command", "file_hash"], ["host", "user", "process"], "records",
                  purpose="Review process executions matching the supplied host, account, executable, or command.")
    if "endpoint security alerts" in s:
        return _p(["host", "user", "severity", "vendor", "file_hash"], ["host", "severity", "vendor"], "aggregate",
                  field_values={"severity": ["high", "critical", "medium"]},
                  text_terms=["alert", "detection", "threat", "ransom"],
                  purpose="Find endpoint/security alerts and summarize them by host, severity, and product.")

    # =================================================================
    # SUSPICIOUS LOGIN ACTIVITY
    # =================================================================
    if "login history" in s:
        return _p(["user", "src_ip", "host"], ["user", "src_ip", "host"], "records",
                  event_codes=["4624", "4625"],
                  field_values={"action": ["login", "logon", "signin"]},
                  purpose="Show authentication history for the supplied account, including source and host.")
    if "unusual login times" in s:
        return _p(["user"], ["user", "time"], "timeline",
                  event_codes=["4624"],
                  purpose="Show the account's login timestamps to compare with its normal working hours.")
    if "source ip addresses" in s:
        return _p(["user"], ["src_ip"], "aggregate",
                  event_codes=["4624", "4625"],
                  field_values={"action": ["login", "logon", "signin"]},
                  purpose="List source IP addresses used by the account, with event counts.")
    if "password changes" in s:
        return _p(["user", "src_ip"], ["user", "action"], "records",
                  event_codes=["4723", "4724"],
                  field_values={"action": ["password", "change", "reset"]},
                  purpose="Find password change or reset events for the account.")

    # =================================================================
    # INSIDER THREAT
    # =================================================================
    if "review user activity" in s:
        return _p(["user", "host"], ["user", "action", "host"], "aggregate",
                  purpose="Summarize the supplied user's activity by action and host.")
    if "review file activity" in s:
        return _p(["host", "user", "file", "file_hash"], ["host", "user", "file"], "records",
                  field_values={"action": ["create", "write", "modify", "delete", "read", "access"]},
                  purpose="Review file access and modification events for the supplied user or endpoint.")
    if "outbound data volume" in s:
        return _p(["host", "user", "dest_ip", "domain"], ["host", "user", "dest_ip"], "sum",
                  field_values={"action": ["allow", "allowed", "accept", "outbound", "established"]},
                  purpose="Sum outbound bytes by host, user, and destination to identify large transfers.",
                  notes="The bytes-out field and direction semantics must be verified for your network sensor. Splunk output coerces to numeric.")
    if "usb activity" in s:
        return _p(["host", "user", "device"], ["host", "user", "device"], "records",
                  event_codes=["2003", "2004", "2100", "2102", "6416"],
                  text_terms=["usb", "removable", "device"],
                  purpose="Find removable-media connection and usage events.")

    # =================================================================
    # ACCOUNT CREATION AND MODIFICATION
    # =================================================================
    if "account creation" in s:
        return _p(["account", "creator", "host"], ["account", "creator"], "records",
                  event_codes=["4720"],
                  purpose="Find new account creation events and the account that performed the creation.")
    if "account changes" in s:
        return _p(["account", "creator", "user"], ["account", "creator", "action"], "records",
                  event_codes=["4722", "4724", "4725", "4726", "4738", "4740"],
                  purpose="Find account enablement, reset, and modification events.")
    if "account creator" in s:
        return _p(["account", "host"], ["creator", "account"], "aggregate",
                  event_codes=["4720"],
                  purpose="Show who created the specified account.")
    if "group membership" in s:
        return _p(["user", "account", "creator", "group"], ["account", "group", "creator"], "records",
                  event_codes=["4728", "4732", "4756", "4757"],
                  purpose="Identify group membership additions or removals and the actor.")

    # =================================================================
    # PERSISTENCE MECHANISMS
    # =================================================================
    if "scheduled-task" in s:
        return _p(["host", "user", "task", "command"], ["host", "user", "task"], "records",
                  event_codes=["4698", "106", "200"],
                  command_terms=["schtasks", "task scheduler"],
                  purpose="Find scheduled-task creation and modification events.")
    if "service installations" in s:
        return _p(["host", "user", "service", "process"], ["host", "user", "service"], "records",
                  event_codes=["7045", "4697"],
                  purpose="Find new Windows service installation events.")
    if "registry changes" in s:
        return _p(["host", "user", "registry"], ["host", "user", "registry"], "records",
                  event_codes=["4657"],
                  command_terms=["reg add", "reg delete", "reg edit"],
                  process_terms=["reg.exe"],
                  purpose="Review registry modification events and registry-related process activity.")
    if "process activity" in s:
        return _p(["host", "user", "process", "command", "file_hash"], ["host", "user", "process"], "records",
                  purpose="Review process executions matching the supplied host, account, executable, or command.")

    # =================================================================
    # SUSPICIOUS NETWORK CONNECTIONS
    # =================================================================
    if "network connections" in s:
        return _p(["host", "user", "dest_ip", "domain", "port", "protocol"], ["host", "dest_ip", "port"], "records",
                  field_values={"action": ["allow", "allowed", "accept", "block", "blocked", "deny", "drop", "established"]},
                  purpose="Review outbound connections from the supplied endpoint or to the supplied destination.")
    if "destination ports" in s:
        return _p(["host", "user", "domain", "dest_ip"], ["dest_ip", "port"], "aggregate",
                  text_terms=["network", "connection"],
                  purpose="Identify remote destinations and ports contacted by the selected host or account.")
    if "allowed firewall" in s:
        return _p(["src_ip", "dest_ip", "port", "protocol", "host"], ["src_ip", "dest_ip", "port"], "aggregate",
                  field_values={"action": ["allow", "allowed", "accept", "permit"]},
                  purpose="Find firewall-allowed traffic matching the supplied network details.")
    if "blocked firewall" in s:
        return _p(["src_ip", "dest_ip", "port", "protocol", "host"], ["src_ip", "dest_ip", "port"], "aggregate",
                  field_values={"action": ["block", "blocked", "deny", "drop", "reject"]},
                  purpose="Find firewall-blocked traffic matching the supplied network details.")

    # =================================================================
    # WEB APPLICATION ATTACKS
    # =================================================================
    if "sql injection" in s:
        return _p(["domain", "uri", "host", "src_ip"], ["src_ip", "uri"], "records",
                  uri_terms=["union select", "or 1=1", "' or '1'='1", "information_schema",
                             "sleep(", "benchmark(", "concat(", "waitfor delay"],
                  purpose="Search web request fields for common SQL injection indicators.",
                  notes="URI substring match is case-insensitive; obfuscated payloads may not be caught by these indicators.")
    if "xss" in s:
        return _p(["domain", "uri", "host", "src_ip"], ["src_ip", "uri"], "records",
                  uri_terms=["<script", "javascript:", "onerror=", "onload=", "alert("],
                  purpose="Search web requests for common cross-site scripting indicators.")
    if "web scanning" in s:
        return _p(["src_ip", "domain", "uri", "response"], ["src_ip", "uri"], "aggregate",
                  field_values={"response": ["404", "403"]},
                  text_terms=["scanner", "scan", "probe", "nikto", "nmap"],
                  purpose="Group web requests by source and URI to identify broad scanning patterns.")
    if "web request scope" in s:
        return _p(["src_ip", "domain", "uri", "method", "response"], ["src_ip", "domain", "uri", "method"], "aggregate",
                  field_values={"method": ["get", "post", "put", "delete", "patch", "head", "options"]},
                  purpose="Map the web request scope for the supplied source, host, or URI.")

    # =================================================================
    # VULNERABILITY EXPLOITATION
    # =================================================================
    if "vulnerability/security alerts" in s or "security alerts" in s:
        return _p(["host", "user", "severity", "vendor", "file_hash"], ["host", "severity", "vendor"], "aggregate",
                  field_values={"severity": ["high", "critical", "medium"]},
                  text_terms=["alert", "detection", "vulnerability", "exploit", "cve"],
                  purpose="Find vulnerability/security alerts and summarize them by host, severity, and product.")
    if "review web activity" in s:
        return _p(["host", "user", "domain", "url", "uri", "src_ip"], ["host", "user", "domain"], "records",
                  field_values={"method": ["get", "post", "put", "delete", "patch"]},
                  purpose="Review web activity associated with the supplied endpoint, account, or indicator.")
    if "review endpoint activity" in s:
        return _p(["host", "user", "process", "command", "file_hash"], ["host", "user", "process"], "records",
                  purpose="Review process executions matching the supplied host, account, executable, or command.")
    if "event timeline" in s:
        return _p(["host", "user", "src_ip", "dest_ip", "file_hash", "domain"], ["time"], "timeline",
                  purpose="Build a chronological event view for the supplied host, account, or indicator.",
                  notes="A timeline is only complete for the data sources and fields available in the selected SIEM.")

    # =================================================================
    # DATA ACCESS AND FILE THEFT
    # =================================================================
    if "review file access" in s:
        return _p(["host", "user", "file", "file_hash"], ["host", "user", "file"], "records",
                  field_values={"action": ["read", "open", "access", "download"]},
                  purpose="Review file access events for the supplied user or endpoint.")
    if "web downloads" in s:
        return _p(["host", "user", "domain", "url", "file"], ["host", "user", "domain"], "records",
                  field_values={"method": ["get"]},
                  text_terms=["download"],
                  purpose="Find web download activity associated with the supplied host or account.")
    if "outbound data volume" in s:
        return _p(["host", "user", "dest_ip", "domain"], ["host", "user", "dest_ip"], "sum",
                  field_values={"action": ["allow", "allowed", "accept", "outbound", "established"]},
                  purpose="Sum outbound bytes by host, user, and destination to identify large transfers.",
                  notes="The bytes-out field and direction semantics must be verified for your network sensor. Splunk output coerces to numeric.")
    if "activity timeline" in s:
        return _p(["host", "user", "src_ip", "dest_ip", "file_hash", "domain"], ["time"], "timeline",
                  purpose="Build a chronological activity view for the supplied host, account, or indicator.",
                  notes="A timeline is only complete for the data sources and fields available in the selected SIEM.")

    # =================================================================
    # ENDPOINT SECURITY INVESTIGATION
    # =================================================================
    if "endpoint security alerts" in s:
        return _p(["host", "user", "severity", "vendor", "file_hash"], ["host", "severity", "vendor"], "aggregate",
                  field_values={"severity": ["high", "critical", "medium"]},
                  text_terms=["alert", "detection", "threat", "malware", "virus"],
                  purpose="Find endpoint/security alerts and summarize them by host, severity, and product.")
    if "process trees" in s:
        return _p(["host", "user", "process", "command"], ["host", "process", "parent_process"], "records",
                  process_terms=["powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "rundll32.exe", "regsvr32.exe"],
                  purpose="Return process and parent-process evidence to reconstruct process relationships.",
                  notes="A true process tree requires process GUID / parent-process identifiers. This query shows available parent-child fields.")
    if "file hashes" in s:
        return _p(["file_hash", "host", "user"], ["file_hash", "host"], "aggregate",
                  text_terms=["hash", "file"],
                  purpose="Search for the supplied file hash and show where it appeared.")
    if "affected hosts" in s:
        return _p(["user", "src_ip", "dest_ip", "domain", "file_hash", "sender"], ["host"], "aggregate",
                  purpose="Search all events matching the supplied indicator and group results by hostname to identify affected endpoints.",
                  notes="This is a pivot: the indicator filters matching activity; hostname is the result grouping. Completeness depends on onboarded logs.")

    # Fallback
    return _p(["host", "user", "src_ip", "dest_ip"], ["host", "user"], "records",
              purpose="Search the selected investigation's relevant event records. Add an indicator to narrow the search.")


PROFILES = {
    (inv, step): step_profile(inv, step)
    for inv, steps in INVESTIGATIONS.items() for step in steps
}


def safe_value(value):
    return str(value or "").strip()


def spl_quote(value):
    value = safe_value(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"' + value + '"'


def kql_quote(value):
    value = safe_value(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"' + value + '"'


def esql_quote(value):
    value = safe_value(value).replace("\\", "\\\\").replace("'", "\\'")
    return "'" + value + "'"


def _parse_time(value, label):
    text = safe_value(value)
    if not text:
        raise ValueError(f"Enter a custom {label} time.")
    normalized = text.replace("T", " ")
    formats = ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S")
    for fmt in formats:
        try:
            return datetime.strptime(normalized, fmt)
        except ValueError:
            continue
    raise ValueError(
        f"Invalid {label} time '{text}'. Use YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS."
    )


def time_bounds(mode, amount, unit, start, end):
    if mode == "Custom":
        start_dt = _parse_time(start, "start")
        end_dt = _parse_time(end, "end")
        if start_dt >= end_dt:
            raise ValueError(
                "Start time must be earlier than end time. "
                f"Got start '{start}' and end '{end}'."
            )
        return start_dt.strftime("%Y-%m-%dT%H:%M:%S"), end_dt.strftime("%Y-%m-%dT%H:%M:%S")

    unit_map = {"Minutes": "m", "Hours": "h", "Days": "d"}
    try:
        n = int(amount)
    except (TypeError, ValueError):
        raise ValueError("Relative time amount must be a whole number.")
    if n < 1 or n > 100000:
        raise ValueError("Relative time amount must be between 1 and 100000.")
    return f"now-{n}{unit_map[unit]}", "now"


def get_mapping(platform, key, mappings):
    return mappings[platform].get(key, key)


def make_filter(field, value, platform, key=None):
    """Return a condition string (no | WHERE prefix)."""
    substring = key in SUBSTRING_FIELDS
    if platform == "Splunk SPL":
        if substring:
            return f'{field}="*{safe_value(value)}*"'
        return f'{field}={spl_quote(value)}'
    if platform == "Microsoft Sentinel KQL":
        if substring:
            return f'tostring({field}) contains {kql_quote(value)}'
        return f'tostring({field}) =~ {kql_quote(value)}'
    # ES|QL
    if substring:
        return f'TO_LOWER(TO_STRING({field})) LIKE "*{safe_value(value).lower()}*"'
    return f"{field} == {esql_quote(value)}"


def build_predicate_strings(platform, profile, f):
    """Turn typed predicate slots into a list of condition strings (no prefix, no AND join)."""
    predicates = []

    if profile["event_codes"]:
        codes = profile["event_codes"]
        ec = f.get("event_id", "event_id")
        if platform == "Splunk SPL":
            predicates.append("(" + " OR ".join(f"{ec}={c}" for c in codes) + ")")
        elif platform == "Microsoft Sentinel KQL":
            predicates.append("(" + " or ".join(f"tostring({ec}) == {kql_quote(c)}" for c in codes) + ")")
        else:
            predicates.append("(" + " OR ".join(f"TO_STRING({ec}) == {esql_quote(c)}" for c in codes) + ")")

    if profile["field_values"]:
        parts = []
        for key, values in profile["field_values"].items():
            field = f.get(key, key)
            for v in values:
                if platform == "Splunk SPL":
                    parts.append(f'{field}={spl_quote(v)}')
                elif platform == "Microsoft Sentinel KQL":
                    parts.append(f'tostring({field}) =~ {kql_quote(v)}')
                else:
                    parts.append(f"{field} == {esql_quote(v)}")
        if parts:
            predicates.append("(" + " OR ".join(parts) + ")")

    def _substr(field, terms):
        if platform == "Splunk SPL":
            return "(" + " OR ".join(f'{field}="*{safe_value(t)}*"' for t in terms) + ")"
        elif platform == "Microsoft Sentinel KQL":
            return "(" + " or ".join(f'tostring({field}) contains {kql_quote(t)}' for t in terms) + ")"
        else:
            return "(" + " OR ".join(
                f'TO_LOWER(TO_STRING({field})) LIKE "*{safe_value(t).lower()}*"' for t in terms
            ) + ")"

    if profile["command_terms"]:
        predicates.append(_substr(f.get("command", "command"), profile["command_terms"]))
    if profile["uri_terms"]:
        predicates.append(_substr(f.get("uri", "uri"), profile["uri_terms"]))
    if profile["file_terms"]:
        predicates.append(_substr(f.get("file", "file"), profile["file_terms"]))

    if profile["process_terms"]:
        field = f.get("process", "process")
        terms = profile["process_terms"]
        if platform == "Splunk SPL":
            predicates.append("(" + " OR ".join(f'{field}={spl_quote(t)}' for t in terms) + ")")
        elif platform == "Microsoft Sentinel KQL":
            predicates.append("(" + " or ".join(f'tostring({field}) =~ {kql_quote(t)}' for t in terms) + ")")
        else:
            predicates.append("(" + " OR ".join(f"{field} == {esql_quote(t)}" for t in terms) + ")")

    if profile["text_terms"]:
        terms = profile["text_terms"]
        if platform == "Splunk SPL":
            predicates.append("(" + " OR ".join(spl_quote(t) for t in terms) + ")")
        elif platform == "Microsoft Sentinel KQL":
            predicates.append("(" + " or ".join(f'tostring(pack_all()) has {kql_quote(t)}' for t in terms) + ")")
        else:
            predicates.append("(" + " OR ".join(
                f'TO_LOWER(TO_STRING(event.original)) LIKE "*{safe_value(t).lower()}*"' for t in terms
            ) + ")")

    return predicates


def build_query(platform, investigation, step, values, time_mode, amount, unit, start, end, mappings):
    profile = PROFILES[(investigation, step)]
    t_start, t_end = time_bounds(time_mode, amount, unit, start, end)
    f = {k: get_mapping(platform, k, mappings) for k in mappings[platform]}
    supplied = {k: safe_value(v) for k, v in values.items() if safe_value(v)}
    is_corr = profile["mode"] == "correlation"

    # -----------------------------------------------------------------
    # Splunk SPL
    # -----------------------------------------------------------------
    if platform == "Splunk SPL":
        index_name = (mappings[platform].get("index") or "main").strip() or "main"
        clauses = [f"index={index_name}", f'earliest="{t_start}"', f'latest="{t_end}"']
        for key, value in supplied.items():
            clauses.append(make_filter(f.get(key, key), value, platform, key=key))
        if not is_corr:
            clauses.extend(build_predicate_strings(platform, profile, f))
        base = " ".join(clauses)

        if is_corr:
            ec = f["event_id"]
            tfield = f["time"]
            hfield = f["host"]
            return (
                base + f' | stats '
                f'count(eval({ec}=4625)) as failed_count '
                f'count(eval({ec}=4624)) as successful_count '
                f'min(eval(if({ec}=4625, {tfield}, null()))) as first_failure '
                f'max(eval(if({ec}=4625, {tfield}, null()))) as last_failure '
                f'min(eval(if({ec}=4624, {tfield}, null()))) as first_success '
                f'dc(eval(if({ec}=4625, {hfield}, null()))) as distinct_failure_hosts '
                f'by {f["user"]} {f["src_ip"]} '
                f'| where failed_count>0 AND successful_count>0 AND first_success > first_failure '
                f'| eval success_after_last_failure=if(first_success > last_failure, "yes", "no") '
                f'| convert ctime(first_failure) ctime(last_failure) ctime(first_success) '
                f'| sort - successful_count\n\n'
                '# Correlation is grouped by account + source IP. Rows require at least one '
                'successful logon that occurred AFTER the first failure. '
                'success_after_last_failure=yes means the success came after the failure '
                'burst ended. Confirm context against raw events before escalation.'
            )

        if profile["mode"] == "timeline":
            return base + f' | sort 0 {f["time"]} | table {f["time"]} ' + " ".join(
                dict.fromkeys([f["host"], f["user"], f["src_ip"], f["dest_ip"], f["process"], f["command"], f["action"]])
            ) + "\n\n# Timeline: inspect the ordered raw events; confirm field availability."
        if profile["mode"] == "sum":
            group_fields = [f.get(x, x) for x in profile["group"]] or [f["host"]]
            return base + f' | stats sum(tonumber({f["bytes_out"]})) as total_outbound_bytes count as events by ' + " ".join(group_fields) + " | sort - total_outbound_bytes"
        if profile["mode"] in ("aggregate", "timeseries"):
            group_fields = [f.get(x, x) for x in profile["group"]]
            if profile["mode"] == "timeseries":
                return base + f' | timechart span=5m count by {f["domain"]}'
            if not group_fields:
                group_fields = [f["host"]]
            return base + " | stats count as event_count by " + " ".join(group_fields) + " | sort - event_count"
        return base + " | sort 0 -" + f["time"] + " | table " + " ".join(
            dict.fromkeys([f["time"], f["host"], f["user"], f["src_ip"], f["dest_ip"],
                           f["domain"], f["url"], f["process"], f["command"], f["file_hash"],
                           f["action"], f["status"], f["event_id"]])
        )

    # -----------------------------------------------------------------
    # Microsoft Sentinel KQL
    # -----------------------------------------------------------------
    if platform == "Microsoft Sentinel KQL":
        override = (mappings[platform].get("table_override") or "").strip()
        table = override if override else SENTINEL_TABLES
        lines = [table, f"| where {f['time']} between (datetime({t_start}) .. datetime({t_end}))"]
        for key, value in supplied.items():
            lines.append("| where " + make_filter(f.get(key, key), value, platform, key=key))
        if not is_corr:
            preds = build_predicate_strings(platform, profile, f)
            if preds:
                lines.append("| where " + " and ".join(preds))

        if is_corr:
            ec = f["event_id"]
            tfield = f["time"]
            hfield = f["host"]
            lines.append(f"| where tostring({ec}) in ('4625', '4624')")
            return "\n".join(lines) + (
                f"\n| summarize "
                f"failed_count = countif(tostring({ec}) == '4625'), "
                f"successful_count = countif(tostring({ec}) == '4624'), "
                f"first_failure = minif({tfield}, tostring({ec}) == '4625'), "
                f"last_failure = maxif({tfield}, tostring({ec}) == '4625'), "
                f"first_success = minif({tfield}, tostring({ec}) == '4624'), "
                f"distinct_failure_hosts = dcountif(tostring({hfield}), tostring({ec}) == '4625') "
                f"by {f['user']}, {f['src_ip']}"
                f"\n| where failed_count > 0 and successful_count > 0 and first_success > first_failure"
                f"\n| extend success_after_last_failure = iff(first_success > last_failure, 'yes', 'no')"
                f"\n| order by successful_count desc\n\n"
                "// Grouped correlation. Rows require a successful logon AFTER the first"
                " failure. success_after_last_failure='yes' means the success came after the"
                " failure burst. Rows depend on EventID-bearing tables inside the union."
            )

        if profile["mode"] == "timeline":
            return "\n".join(lines) + f"\n| order by {f['time']} asc\n| project {f['time']}, {f['host']}, {f['user']}, {f['src_ip']}, {f['dest_ip']}, {f['process']}, {f['action']}"
        if profile["mode"] == "sum":
            group = [f.get(x, x) for x in profile["group"]]
            return "\n".join(lines) + f"\n| summarize total_outbound_bytes=sum(tolong({f['bytes_out']})), events=count() by " + ", ".join(group) + "\n| order by total_outbound_bytes desc"
        if profile["mode"] == "timeseries":
            return "\n".join(lines) + f"\n| summarize event_count=count() by bin({f['time']}, 5m), {f['domain']}\n| order by {f['time']} asc"
        if profile["mode"] == "aggregate":
            group = [f.get(x, x) for x in profile["group"]] or [f["host"]]
            return "\n".join(lines) + "\n| summarize event_count=count() by " + ", ".join(group) + "\n| order by event_count desc"
        return "\n".join(lines) + f"\n| order by {f['time']} desc\n| take 500"

    # -----------------------------------------------------------------
    # Elastic ES|QL
    # -----------------------------------------------------------------
    index_pattern = (mappings[platform].get("index_pattern") or "logs-*").strip() or "logs-*"
    time_field = f["time"]

    conditions = []
    if t_start.startswith("now-"):
        conditions.append(f"{time_field} >= NOW() - {t_start[4:].upper()} AND {time_field} <= NOW()")
    else:
        conditions.append(f"{time_field} >= {esql_quote(t_start)} AND {time_field} <= {esql_quote(t_end)}")

    for key, value in supplied.items():
        conditions.append(make_filter(f.get(key, key), value, platform, key=key))

    if not is_corr:
        for p in build_predicate_strings(platform, profile, f):
            conditions.append(p)

    lines = [f"FROM {index_pattern}", "| WHERE " + " AND ".join(conditions)]

    if is_corr:
        ec = f["event_id"]
        lines.append(f"| WHERE TO_STRING({ec}) IN ('4625', '4624')")
        return "\n".join(lines) + (
            f"\n| STATS "
            f"failed_count = COUNT(*) WHERE TO_STRING({ec}) == '4625', "
            f"successful_count = COUNT(*) WHERE TO_STRING({ec}) == '4624', "
            f"first_failure = MIN({time_field}) WHERE TO_STRING({ec}) == '4625', "
            f"last_failure = MAX({time_field}) WHERE TO_STRING({ec}) == '4625', "
            f"first_success = MIN({time_field}) WHERE TO_STRING({ec}) == '4624' "
            f"BY {f['user']}, {f['src_ip']}"
            f"\n| WHERE failed_count > 0 AND successful_count > 0 AND first_success > first_failure"
            f"\n| EVAL success_after_last_failure = CASE(first_success > last_failure, \"yes\", \"no\")"
            f"\n| SORT successful_count DESC\n\n"
            "// Requires ES|QL 8.13+ for conditional STATS. Rows require a success after"
            " the first failure. success_after_last_failure='yes' means the success came"
            " after the failure burst."
        )

    if profile["mode"] == "timeline":
        return "\n".join(lines) + f"\n| SORT {time_field} ASC\n| KEEP {time_field}, {f['host']}, {f['user']}, {f['src_ip']}, {f['dest_ip']}, {f['process']}, {f['action']}\n| LIMIT 500"
    if profile["mode"] == "sum":
        group = ", ".join(f.get(x, x) for x in profile["group"])
        return "\n".join(lines) + f"\n| STATS total_outbound_bytes = SUM({f['bytes_out']}), events = COUNT(*) BY {group}\n| SORT total_outbound_bytes DESC"
    if profile["mode"] == "timeseries":
        return "\n".join(lines) + f"\n| STATS event_count = COUNT(*) BY BUCKET({time_field}, 5 minutes), {f['domain']}\n| SORT {time_field} ASC"
    if profile["mode"] == "aggregate":
        group = ", ".join(f.get(x, x) for x in profile["group"]) or f["host"]
        return "\n".join(lines) + f"\n| STATS event_count = COUNT(*) BY {group}\n| SORT event_count DESC"
    return "\n".join(lines) + f"\n| SORT {time_field} DESC\n| LIMIT 500"


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1120x850")
        self.root.minsize(900, 700)
        self.platform = tk.StringVar(value="Splunk SPL")
        self.investigation = tk.StringVar(value=list(INVESTIGATIONS)[0])
        self.step = tk.StringVar(value=INVESTIGATIONS[self.investigation.get()][0])
        self.time_mode = tk.StringVar(value="Last")
        self.time_amount = tk.StringVar(value="24")
        self.time_unit = tk.StringVar(value="Hours")
        self.start_time = tk.StringVar(value="2026-12-01 00:00")
        self.end_time = tk.StringVar(value="2026-12-01 23:59")
        self.mappings = json.loads(json.dumps(DEFAULT_MAPPINGS))
        self.input_vars = {}
        self.output_text = None
        self.profile_label = None
        self.input_frame = None
        self.step_combo = None
        self._build_ui()
        self._refresh_step()
        self._refresh_time_controls()

    def _build_ui(self):
        if USE_CTK:
            ctk.set_appearance_mode("dark")
            ctk.set_default_color_theme("blue")
            self.main = ctk.CTkFrame(self.root, fg_color="#0d1117")
            self.main.pack(fill="both", expand=True)
            self._ctk = True
        else:
            self.root.configure(bg="#0d1117")
            self.main = tk.Frame(self.root, bg="#0d1117")
            self.main.pack(fill="both", expand=True)
            self._ctk = False

        title = self._label(self.main, "SIEM Query Generator", 22, True)
        title.pack(anchor="w", padx=18, pady=(14, 2))
        subtitle = self._label(self.main, "Generate investigation queries for Splunk SPL, Sentinel KQL, and Elastic ES|QL Engineered by Sohail Khan SOC Analyst", 10)
        subtitle.pack(anchor="w", padx=18, pady=(0, 10))

        top = self._frame(self.main)
        top.pack(fill="x", padx=16, pady=5)
        self._label(top, "SIEM language").grid(row=0, column=0, sticky="w", padx=8, pady=6)
        self._combo(top, self.platform, list(DEFAULT_MAPPINGS), 0, 1, 230, self._on_platform)
        self._label(top, "Investigation").grid(row=0, column=2, sticky="w", padx=8, pady=6)
        self._combo(top, self.investigation, list(INVESTIGATIONS), 0, 3, 300, self._on_investigation)

        timebox = self._frame(self.main)
        timebox.pack(fill="x", padx=16, pady=5)
        self._label(timebox, "Time range").grid(row=0, column=0, padx=8, pady=7, sticky="w")
        self.time_mode_combo = self._combo(timebox, self.time_mode, ["Last", "Custom"], 0, 1, 100, self._refresh_time_controls)
        self._label(timebox, "Amount").grid(row=0, column=2, padx=5)
        self.amount_entry = self._entry(timebox, self.time_amount, 7)
        self.amount_entry.grid(row=0, column=3, padx=5, pady=6)
        self.unit_combo = self._combo(timebox, self.time_unit, ["Minutes", "Hours", "Days"], 0, 4, 110)
        self._label(timebox, "Start (local SIEM time)").grid(row=1, column=0, padx=8, pady=6, sticky="w")
        self.start_entry = self._entry(timebox, self.start_time, 20)
        self.start_entry.grid(row=1, column=1, padx=5, pady=6, sticky="w")
        self._label(timebox, "End (local SIEM time)").grid(row=1, column=2, padx=5, pady=6, sticky="w")
        self.end_entry = self._entry(timebox, self.end_time, 20)
        self.end_entry.grid(row=1, column=3, padx=5, pady=6, sticky="w")

        work = self._frame(self.main)
        work.pack(fill="x", padx=16, pady=5)
        self._label(work, "Investigation step").grid(row=0, column=0, padx=8, pady=7, sticky="w")
        self.step_combo = self._combo(work, self.step, INVESTIGATIONS[self.investigation.get()], 0, 1, 380, self._refresh_step)
        self._label(work, "Choose one step. Its own input fields appear below.").grid(row=0, column=2, padx=8, sticky="w")

        self.profile_label = self._label(work, "", 10)
        self.profile_label.grid(row=1, column=0, columnspan=3, sticky="w", padx=8, pady=(2, 6))
        self.input_frame = self._frame(work)
        self.input_frame.grid(row=2, column=0, columnspan=3, sticky="ew", padx=6, pady=4)

        actions = self._frame(self.main)
        actions.pack(fill="x", padx=16, pady=6)
        self._button(actions, "Generate query", self.generate).pack(side="left", padx=6, pady=7)
        self._button(actions, "Copy query", self.copy_query).pack(side="left", padx=6, pady=7)
        self._button(actions, "Export .txt", self.export_query).pack(side="left", padx=6, pady=7)
        self._button(actions, "Field mapping editor", self.open_mapping).pack(side="left", padx=6, pady=7)

        outbox = self._frame(self.main)
        outbox.pack(fill="both", expand=True, padx=16, pady=(4, 8))
        self._label(outbox, "Generated query", 13, True).pack(anchor="w", padx=8, pady=(7, 3))

        if self._ctk:
            self.output_text = ctk.CTkTextbox(outbox, font=("Consolas", 12),
                                              fg_color="#080c12", text_color="#d6e2f0")
            self.output_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        else:
            text_frame = tk.Frame(outbox, bg="#080c12")
            text_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))
            yscroll = ttk.Scrollbar(text_frame, orient="vertical")
            xscroll = ttk.Scrollbar(text_frame, orient="horizontal")
            self.output_text = tk.Text(text_frame, bg="#080c12", fg="#d6e2f0",
                                       insertbackground="white", font=("Consolas", 11),
                                       wrap="none", height=18,
                                       yscrollcommand=yscroll.set,
                                       xscrollcommand=xscroll.set)
            yscroll.config(command=self.output_text.yview)
            xscroll.config(command=self.output_text.xview)
            yscroll.pack(side="right", fill="y")
            xscroll.pack(side="bottom", fill="x")
            self.output_text.pack(side="left", fill="both", expand=True)
        self.output_text.insert("1.0", "Select an investigation step and click Generate query.")

        note = self._label(self.main, "Query generator only — it does not run searches. Validate data sources, field mappings, and syntax in your SIEM.", 9)
        note.pack(anchor="w", padx=18, pady=(0, 2))

        footer = self._label(self.main, "Sohail Khan | SOC Analyst", 10, True)
        footer.pack(anchor="center", padx=18, pady=(0, 10))

    def _frame(self, parent):
        if self._ctk:
            return ctk.CTkFrame(parent, fg_color="#161b22", corner_radius=8)
        return tk.Frame(parent, bg="#161b22", highlightbackground="#30363d", highlightthickness=1)

    def _label(self, parent, text, size=11, bold=False):
        font = ("Segoe UI", size, "bold" if bold else "normal")
        if self._ctk:
            return ctk.CTkLabel(parent, text=text, font=font, text_color="#e6edf3")
        return tk.Label(parent, text=text, font=font,
                        bg=parent.cget("bg") if "bg" in parent.keys() else "#161b22",
                        fg="#e6edf3", anchor="w", justify="left", wraplength=1000)

    def _entry(self, parent, variable, width=22):
        if self._ctk:
            return ctk.CTkEntry(parent, textvariable=variable, width=width * 9)
        return tk.Entry(parent, textvariable=variable, width=width, bg="#0d1117",
                        fg="#e6edf3", insertbackground="white", relief="flat")

    def _combo(self, parent, variable, values, row, col, width=200, command=None):
        if self._ctk:
            widget = ctk.CTkComboBox(parent, variable=variable, values=values, width=width,
                                     command=(lambda _v: command()) if command else None)
            widget.grid(row=row, column=col, padx=6, pady=5, sticky="w")
        else:
            widget = ttk.Combobox(parent, textvariable=variable, values=values,
                                  width=max(12, width // 9), state="readonly")
            widget.grid(row=row, column=col, padx=6, pady=5, sticky="w")
            if command:
                widget.bind("<<ComboboxSelected>>", lambda _e: command())
        return widget

    def _button(self, parent, text, command):
        if self._ctk:
            return ctk.CTkButton(parent, text=text, command=command,
                                 fg_color="#238636", hover_color="#2ea043")
        return tk.Button(parent, text=text, command=command, bg="#238636",
                         fg="white", relief="flat", padx=12, pady=5)

    def _on_platform(self, *_):
        self._refresh_step()

    def _on_investigation(self, *_):
        steps = INVESTIGATIONS[self.investigation.get()]
        self.step.set(steps[0])
        if self._ctk:
            self.step_combo.configure(values=steps)
        else:
            self.step_combo["values"] = steps
        self._refresh_step()

    def _refresh_step(self, *_):
        inv, step = self.investigation.get(), self.step.get()
        if (inv, step) not in PROFILES:
            return
        profile = PROFILES[(inv, step)]
        for child in self.input_frame.winfo_children():
            child.destroy()
        self.input_vars = {}
        self.profile_label.configure(text=f"Purpose: {profile['purpose']}\nNote: {profile['notes']}")
        if not profile["inputs"]:
            self._label(self.input_frame, "No extra input is required for this step.").grid(
                row=0, column=0, sticky="w", padx=8, pady=5)
        else:
            for i, key in enumerate(profile["inputs"]):
                label, help_text = INPUTS[key]
                base_row = (i // 2) * 3
                col = (i % 2) * 2
                self._label(self.input_frame, label).grid(row=base_row, column=col,
                                                          sticky="w", padx=8, pady=(6, 0))
                var = tk.StringVar()
                self.input_vars[key] = var
                self._entry(self.input_frame, var, 24).grid(row=base_row, column=col + 1,
                                                            sticky="w", padx=6, pady=(6, 0))
                self._label(self.input_frame, help_text, 9).grid(row=base_row + 1, column=col,
                                                                 columnspan=2, sticky="w",
                                                                 padx=8, pady=(0, 4))
        self._clear_output()

    def _clear_output(self):
        self.output_text.delete("1.0", "end")
        self.output_text.insert("1.0", "Click Generate query to build the query for the selected step.")

    def _refresh_time_controls(self, *_):
        custom = self.time_mode.get() == "Custom"
        state = "normal" if custom else "disabled"
        for widget in (self.start_entry, self.end_entry):
            try: widget.configure(state=state)
            except Exception: pass
        for widget in (self.amount_entry, self.unit_combo):
            try: widget.configure(state="disabled" if custom else "normal")
            except Exception: pass

    def generate(self):
        try:
            values = {k: v.get() for k, v in self.input_vars.items()}
            query = build_query(self.platform.get(), self.investigation.get(), self.step.get(),
                                values, self.time_mode.get(), self.time_amount.get(),
                                self.time_unit.get(), self.start_time.get(), self.end_time.get(),
                                self.mappings)
            self.output_text.delete("1.0", "end")
            self.output_text.insert("1.0", query)
        except Exception as exc:
            messagebox.showerror("Cannot generate query", str(exc))

    def copy_query(self):
        query = self.output_text.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(query)
        self.root.update()
        messagebox.showinfo("Copied", "Query copied to clipboard.")

    def export_query(self):
        query = self.output_text.get("1.0", "end-1c")
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                    filetypes=[("Text file", "*.txt"), ("All files", "*.*")],
                    initialfile="siem_query.txt")
        if path:
            with open(path, "w", encoding="utf-8") as file:
                file.write(query)
            messagebox.showinfo("Exported", f"Query saved to:\n{path}")

    def open_mapping(self):
        win = tk.Toplevel(self.root)
        win.title("Editable Field Mapping")
        win.geometry("850x650")
        win.configure(bg="#0d1117")
        platform_var = tk.StringVar(value=self.platform.get())
        bar = tk.Frame(win, bg="#161b22")
        bar.pack(fill="x", padx=10, pady=10)
        tk.Label(bar, text="Platform", bg="#161b22", fg="white").pack(side="left", padx=8)
        combo = ttk.Combobox(bar, textvariable=platform_var, values=list(DEFAULT_MAPPINGS),
                             state="readonly", width=28)
        combo.pack(side="left", padx=8)
        body = tk.Frame(win, bg="#0d1117")
        body.pack(fill="both", expand=True, padx=10, pady=5)
        canvas = tk.Canvas(body, bg="#0d1117", highlightthickness=0)
        scrollbar = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg="#0d1117")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        vars_by_key = {}

        def populate(*_):
            for child in inner.winfo_children(): child.destroy()
            vars_by_key.clear()
            for row, (key, value) in enumerate(self.mappings[platform_var.get()].items()):
                tk.Label(inner, text=key, width=18, anchor="w", bg="#0d1117",
                         fg="#e6edf3").grid(row=row, column=0, padx=5, pady=3, sticky="w")
                var = tk.StringVar(value=value)
                vars_by_key[key] = var
                tk.Entry(inner, textvariable=var, width=45, bg="#161b22", fg="#e6edf3",
                         insertbackground="white").grid(row=row, column=1, padx=5, pady=3, sticky="w")
            tk.Label(inner, text="Canonical field names are on the left. Set the matching field name from your data on the right.",
                     bg="#0d1117", fg="#9da7b3", wraplength=700).grid(row=len(vars_by_key),
                     column=0, columnspan=2, sticky="w", padx=5, pady=10)

        def save():
            for key, var in vars_by_key.items():
                self.mappings[platform_var.get()][key] = var.get().strip()
            messagebox.showinfo("Saved", f"{platform_var.get()} field mappings updated for this session.")

        combo.bind("<<ComboboxSelected>>", populate)
        populate()
        tk.Button(win, text="Save mappings", command=save, bg="#238636", fg="white",
                  relief="flat", padx=14, pady=6).pack(pady=10)


def main():
    root = ctk.CTk() if USE_CTK else tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
