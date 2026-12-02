# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="400" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/Busayo-O/threat-hunting-scenario-tor/blob/main/threat-hunting-scenario-tor-event-creation.md)

## Platforms and Languages Leveraged
- Windows 10 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Tor Browser

##  Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls because recent network logs show unusual encrypted traffic patterns and connections to known TOR entry nodes. Additionally, there have been anonymous reports of employees discussing ways to access restricted sites during work hours. The goal is to detect any TOR usage and analyze related security incidents to mitigate potential risks. If any use of TOR is found, notify management.

### High-Level TOR-Related IoC Discovery Plan

- **Check `DeviceFileEvents`** for any `tor(.exe)` or `firefox(.exe)` file events.
- **Check `DeviceProcessEvents`** for any signs of installation or usage.
- **Check `DeviceNetworkEvents`** for any signs of outgoing connections over known TOR ports.

---

## Steps Taken

### 1. Searched the `DeviceFileEvents` Table

Searched for any file that had the string "tor" in it and discovered what looks like the user "employee" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop, and the creation of a file called `tor-shopping-list.txt` on the desktop at `2026-12-02T15:35:17Z` . These events began at `2026-12-02T15:15:28.3447538Z`.

**Query used to locate events:**

```kql
DeviceFileEvents  
| where DeviceName == "bu-vm-26"  
| where InitiatingProcessAccountName == "labuser"  
| where FileName contains "tor"  
| where Timestamp >= datetime(2026-12-02 15:15:28.3447538Z)  
| order by Timestamp desc  
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```
<img width="1212" alt="image" src="https://i.imgur.com/GW2uXt4.png">

---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-16.0.3.exe". Based on the logs returned, at `2026-12-02T15:16:19Z`, an employee on the "bu-vm-26" device ran the file `tor-browser-windows-x86_64-portable-16.0.3.exe` from their Downloads folder, using a command that triggered a silent installation.

**Query used to locate event:**

```kql

DeviceProcessEvents  
| where DeviceName == "bu-vm-26"  
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-16.0.3.exe"  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
```
<img width="1212" alt="image" src="https://i.imgur.com/FFRNzCz.png">

---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user "labuser" actually opened the TOR browser. There was evidence that they did open it at `2026-12-02T15:15:28.3447538Z`. There were several other instances of `firefox.exe` (TOR) as well as `tor.exe` spawned afterwards.

**Query used to locate events:**

```kql
DeviceProcessEvents  
| where DeviceName == "bu-vm-26"  
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine  
| order by Timestamp desc
```
<img width="1212" alt="image" src="https://i.imgur.com/wmvaE0l.png">

---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

Searched for any indication the TOR browser was used to establish a connection using any of the known TOR ports. At `2026-12-02T15:17:52Z`, an employee on the "threat-hunt-lab" device successfully established a connection to the remote IP address `176.198.159.33` on port `9001`. The connection was initiated by the process `tor.exe`, located in the folder `c:\users\employee\desktop\tor browser\browser\torbrowser\tor\tor.exe`. There were a couple of other connections to sites over port `443`.

**Query used to locate events:**

```kql
DeviceNetworkEvents  
| where DeviceName == "bu-vm-26"  
| where InitiatingProcessAccountName != "system"  
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")  
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "80", "443")  
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath  
| order by Timestamp desc
```
<img width="1212" alt="image" src="https://i.imgur.com/T3E7cqC.png">

---

## Chronological Event Timeline 

### Chronological Event Timeline

All events occurred on **December 02, 2026** on device **bu-vm-26-** by user **labuser**. All times are in UTC

| Timestamp          | Event Type       | Description                                                                                                      |
|--------------------|------------------|------------------------------------------------------------------------------------------------------------------|
| 15:15:28 PM        | File Event       | TOR Browser installer renamed: `tor-browser-windows-x86_64-portable-16.0.3.exe` in `C:\Users\labuser\Downloads\` |
| 15:16:19 PM        | Process Event    | TOR Browser installer process started (`tor-browser-windows-x86_64-portable-16.0.3.exe`)                          |
| 15:16:19 PM        | File Event       | TOR Browser installer deleted from Downloads folder after execution                                              |
| 15:16:25 PM        | Process Event    | Silent installation executed: `tor-browser-windows-x86_64-portable-15.0.3.exe /S`                                |
| 15:16:45 PM        | Process          | The installer launches `firefox.exe` |
| 15:17:03 PM        | Process          | `tor.exe` starts; SOCKS port 9150, control port 9151, `DisableNetwork 1` |
| 15:17:21 PM        | Process          | `firefox.exe` relaunched from `explorer.exe` (second launch) |
| 15:17:47 PM        | Process          | `firefox.exe` and `tor.exe` start again from `explorer.exe` (third launch, the session that was used) |
| 15:17:48 PM        | Process          | Browser tabs are opened |
| 15:17:52 PM        | Network          | First outbound `tor.exe` connection to a TOR relay (`87.229.85.197:9001`) |
| 15:17:55 PM        | Network          | `tor.exe` connects to `85.190.99.111:9001` |
| 15:18:16 PM        | Network          | Failed connection attempts to `155.4.42.208:9003` and `193.1.12.167:8443` |
| 15:18:22 PM        | Network          | Successful connections to `51.91.241.137:9001`, `185.4.115.71:9001`, `64.65.0.100:443` and `85.23.8.178:443` |
| 15:18:43 PM        | Network          | Three failed connection attempts (ports 993 and 9000) |
| 15:19:23 PM        | Network          | Last event in the export: `185.4.115.71:9001` |
| 15:23:58 PM        | Process          | Additional browser tabs are opened (tabs 9 and 10) |
| 15:35:17 PM        | File             | `tor-shopping-list.txt.lnk` is created in the Recent folder by `explorer.exe` |
| 15:35:43 PM        | File             | `New Text Document.txt` is created in the Desktop folder `tor-shopping-list.txt` |
| 15:35:48 PM        | File             | The file is renamed to `file.txt` |
| 15:35:50 PM        | Process          | Notepad opens `file.txt` |

                                                  
---


## Chronological Event Timeline 

### 1. File Download - TOR Installer

- **Timestamp:** 2026-12-02T15:15:28.3447538Z
- **Event:** The installer file tor-browser-windows-x86_64-portable-16.0.3.exe was renamed in the Downloads folder of user "labuser". This is the first TOR-related event recorded. The download itself is not in the logs, because the VM was not yet reporting to Defender for Endpoint.
- **Action:** File rename detected.
- **File Path:** C:\Users\labuser\Downloads\tor-browser-windows-x86_64-portable-16.0.3.exe
  
### 2. Process Execution - TOR Browser Installation

- **Timestamp:** 2026-12-02T15:16:19Z
- **Event:** The user "labuser" ran tor-browser-windows-x86_64-portable-16.0.3.exe from explorer.exe. The command line contained no silent-install switch, so the installation was run interactively. The installer was deleted from Downloads at the same second, and TOR Browser files were extracted to the Desktop between 15:16:25Z and 15:17:00Z.
- **Action:** Process creation detected.
- **Command:** tor-browser-windows-x86_64-portable-16.0.3.exe
- **File Path:** C:\Users\labuser\Downloads\tor-browser-windows-x86_64-portable-16.0.3.exe

### 3. Process Execution - TOR Browser Launch

- **Timestamp:** 2026-12-02T15:16:45Z
- **Event:** The installer launched firefox.exe (TOR Browser). tor.exe started at 15:17:03Z with its SOCKS proxy on 127.0.0.1:9150 and DisableNetwork 1. The user then relaunched the browser from explorer.exe at 15:17:21Z and again at 15:17:47Z, when firefox.exe and tor.exe started for the session that was used. Additional browser tabs were opened between 15:17:48Z and 15:24:05Z.
- **Action:** Process creation of TOR browser-related executables detected.
- **File Path:** C:\Users\labuser\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`

### 4. Network Connection - TOR Network

- **Timestamp:** 2026-12-02T15:17:52Z
- **Event:** A network connection to IP 87.229.85.197 on port 9001 was established by tor.exe, confirming TOR network activity. This is the first outbound connection from tor.exe.
- **Action:** Connection success.
- **Process:** tor.exe
- **File Path:** c:\users\labuser\desktop\tor browser\browser\torbrowser\tor\tor.exe

### 5. Additional Network Connections - TOR Browser Activity

- **Timestamps:**
- 2026-12-02T15:17:55Z - Connected to 85.190.99.111 on port 9001.
- 2026-12-02T15:18:16Z and 2026-12-02T15:18:19Z - Failed attempts to 155.4.42.208 on port 9003 and 193.1.12.167 on port 8443.
- 2026-12-02T15:18:22Z - Connected to 51.91.241.137 on port 9001, 185.4.115.71 on port 9001, 64.65.0.100 on port 443, and 85.23.8.178 on port 443.
- 2026-12-02T15:18:43Z - Three failed attempts, on ports 993 and 9000.
- 2026-12-02T15:19:23Z - Connected to 185.4.115.71 on port 9001 (the last event in the export).
- **Event:** Additional TOR relay connections were established, with some failed attempts, indicating ongoing activity by user "labuser" through the TOR browser.
- **Action:** Multiple successful connections detected.
  
### 6. File Creation - TOR Shopping List

- **Timestamp:** 2026-12-02T15:35:43Z
- **Event:** The user "labuser" created a folder named tor-shopping-list.txt on the Desktop. A shortcut tor-shopping-list.txt.lnk was created in the Recent folder at 15:35:17Z, a new text document was created inside the folder at 15:35:43Z, and it was renamed to file.txt at 15:35:48Z. Notepad opened the file at 15:35:50Z.
- **Action:** File creation, rename and open detected.
- **File Path:** C:\Users\labuser\Desktop\tor-shopping-list.txt\file.txt

---

## Summary

The user "labuser" on the "bu-vm-26" device initiated and completed the installation of the TOR browser. They proceeded to launch the browser, establish connections within the TOR network, and created various files related to TOR on their desktop, including a file named `tor-shopping-list.txt`. This sequence of activities indicates that the user actively installed, configured, and used the TOR browser, likely for anonymous browsing purposes, with possible documentation in the form of the "shopping list" file.

---

## Response Taken

TOR usage was confirmed on the endpoint `bu-vm-26` by the user `labuser`. The device was isolated, and the user's direct manager was notified.

---
