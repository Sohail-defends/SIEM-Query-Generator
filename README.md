SIEM Query Generator

A practical tool for building SIEM queries around real-world SOC investigation scenarios.

Writing SIEM queries is an important part of a SOC analyst's daily work. During an investigation, analysts need to search security logs, identify suspicious activity, examine related events, and collect evidence.

I built SIEM Query Generator to make query writing more organized and help simplify this process.

The application allows users to select a SIEM platform, choose an investigation scenario, enter relevant details, configure a custom time range, and generate query templates through a simple desktop interface.

 Project Overview

SIEM Query Generator is a Python-based desktop application designed to assist with common SOC investigation tasks.

Instead of starting every investigation with a blank query, users can select from predefined investigation workflows and generate queries based on their selected platform and investigation details.

The goal is to make SIEM query generation more accessible, structured, and practical for cybersecurity learners and security analysts.

✨ Key Features

- Multiple SIEM Platforms: Generate query templates for supported platforms, including Splunk, Microsoft Sentinel, and Elastic.
- 20 Investigation Scenarios: Choose from a range of common security investigation scenarios.
- Flexible Field Mapping: Enter investigation details such as usernames, source IPs, hostnames, senders, recipients, domains, and other relevant fields.
- Custom Time Range: Set your own start and end times for an investigation.
- Investigation-Based Queries: Generate queries for individual investigation steps instead of relying on one generic search.
- Custom Index / Table: Specify the index or table used by your SIEM environment.
- Query Management: Copy and export generated queries for further use.
- Desktop Interface: A dark-themed graphical interface built with Python and CustomTkinter.

 Supported Investigation Scenarios

The application includes 20 investigation scenarios:

1. Brute-Force Attack
2. Compromised Account
3. Phishing Email
4. Malicious PowerShell
5. Malware Infection
6. Suspicious DNS Traffic
7. Command-and-Control Activity
8. Lateral Movement
9. Privilege Escalation
10. Data Exfiltration
11. Ransomware Activity
12. Suspicious Login Activity
13. Insider Threat
14. Account Creation and Modification
15. Persistence Mechanisms
16. Suspicious Network Connections
17. Web Application Attacks
18. Vulnerability Exploitation
19. Data Access and File Theft
20. Endpoint Security Investigation

🛠️ Built With

- Python
- CustomTkinter
- Tkinter
- JSON
- Regular Expressions

💻 Getting Started

There are two ways to use the application.

Option 1: Windows Executable

You can run the application without installing Python.

1. Download "SIEM Query Generator v1.exe" from the repository.
2. Open the executable.
3. Select your SIEM platform.
4. Choose an investigation scenario.
5. Enter the relevant investigation fields.
6. Set your custom time range.
7. Generate and review your query.

Option 2: Run Using Python

First, download or clone this repository.

Install the required dependency:

pip install -r requirements.txt

Run the application:

python "SIEM Query Generator v1.py"

⚠️ Important Notes

- The application generates query templates locally. It does not directly connect to or execute queries inside a SIEM platform.
- Generated queries may need adjustments depending on your SIEM configuration.
- Always verify index names, table names, field names, event sources, time settings, and query syntax before using a generated query.
- Query results depend on the logs and data available in your environment.

🎯 Why I Built This Project

While learning cybersecurity and SOC operations, I realized that writing SIEM queries involves more than remembering syntax. An analyst also needs to understand which fields to search, what events to investigate, and how different activities may be connected.

I wanted to build something practical that brings these investigation steps together in one place.

This project helped me work on Python development while improving my understanding of SIEM platforms, security logs, and common SOC investigation workflows.

👨‍💻 About

Sohail Defends

Cybersecurity | SOC Operations | Blue Team

## 📸 Application Screenshots

![Screenshot 195](screenshots/Screenshot%20(195).png)

![Screenshot 196](screenshots/Screenshot%20(196).png)

![Screenshot 197](screenshots/Screenshot%20(197).png)

![Screenshot 198](screenshots/Screenshot%20(198).png)

![Screenshot 199](screenshots/Screenshot%20(199).png)

![Screenshot 200](screenshots/Screenshot%20(200).png)

![Screenshot 201](screenshots/Screenshot%20(201).png)

![Screenshot 202](screenshots/Screenshot%20(202).png)

![Screenshot 203](screenshots/Screenshot%20(203).png)
