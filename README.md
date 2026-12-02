# fish-virustotal-client
A VirusTotal client, written in Fish.

## You need fish to use this script:

## Installing Fish
Debian:
```bash
sudo apt install fish
```

Fedora:
```bash
sudo dnf install fish
```

Arch Linux:
```bash
sudo pacman -S fish
```

You still need to install these:

## Installing curl:
Debian:
```bash
sudo apt install curl
```

Fedora:
```bash
sudo dnf install curl
```

Arch Linux:
```bash
sudo pacman -S curl
```

## Installing jq
Debian:
```bash
sudo apt install jq
```

Fedora:
```bash
sudo dnf install jq
```

Arch Linux:
```bash
sudo pacman -S jq
```

## Usage:

Make it executable:
```bash
chmod +x vt-fish.fish
```

Execute:
```bash
./vt-fish.fish
```

A menu will appear.

## 1. Scan a file

First, it will ask for the path of the file to be checked.

The file size cannot exceed 32 MB. The script also checks this.

After that, it uploads the file to VirusTotal, and the scan begins. Every 20 seconds, it checks whether the file scan has been completed. If it has, it displays the information. Such as how many engines flagged the file. After that, the script creates a text file to the home folder containing more detailed information, including which specific engines flagged it.

## 2. Check a file by hash

Here, you need to provide the hash (e.g., SHA-256) of the file, you want to check. The script determines whether a VirusTotal report exists for that hash, if found, it displays the information and makes a file containing the report. This also works for hashes of larger files (exceeding 32MB). However, if the file has not yet been uploaded, no report will be returned.

## 3. Check a URL

This does almost the same thing as the first option, except it asks for a URL instead of a file path.

## API key

You will need a free VirusTotal API key. At the beginning of the code, you must ender your API key between the double quotation marks in the line 'set APIKEY "YOUR-API-KEY-HERE". Delet 'YOUR-API-KEY-HERE' and replace it with your key. Then save the file.