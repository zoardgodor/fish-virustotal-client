#!/usr/bin/env fish

set APIKEY "YOUR-API-KEY-HERE" # Replace with your VirusTotal API key

if test $APIKEY = "YOUR-API-KEY-HERE"
    echo "Please set your VirusTotal API key in the script."
    exit
end

if not type -q curl
    read -P "curl is not installed. Do you want to install it now? (Only on Debian-based systems) [y/n] " curlinst
    if test "$curlinst" = "y"
        if type -q apt
            sudo apt update && sudo apt install curl -y
        else
            echo "Please install curl manually"
            exit
        end
    else
        echo "Please install curl manually"
        exit
    end
end

if not type -q jq
    read -P "jq is not installed. Do you want to install it now? (Only on Debian-based systems) [y/n] " jqinst
    if test "$jqinst" = "y"
        if type -q apt
            sudo apt update && sudo apt install jq -y
        else
            echo "Please install jq manually"
            exit
        end
    else
        echo "Please install jq manually"
        exit
    end
end
clear
echo "VirusTotal fish client"
echo "-------------"
echo "1. Scan a file"
echo "2. Check a file by hash"
echo "3. Check a URL"
echo "q. Quit"
read -P "Choose an option: " option
switch "$option"
    case "1"
        read -P "Enter the file path to scan: " fpath
        if not test -f "$fpath"
            echo "File does not exist."
            exit
        end
        if test (stat -c %s "$fpath") -gt 32000000
            echo "File size exceeds 32MB limit."
            exit
        end
        echo "Uploading file to VirusTotal..."
        set output (curl --show-error --progress-bar --connect-timeout 15 --max-time 300 --request POST \
        --url https://www.virustotal.com/api/v3/files \
        --header 'accept: application/json' \
        --header "x-apikey: $APIKEY" \
        --form "file=@$fpath" | string collect)
        set url (printf '%s\n' "$output" | jq -r '.data.links.self // empty')
        if test -z "$url"
            set anid (printf '%s\n' "$output" | jq -r 'if .data.type == "analysis" then .data.id // empty else empty end')
            if test -n "$anid"
                set url "https://www.virustotal.com/api/v3/analyses/$anid"
            else
                set error (printf '%s\n' "$output" | jq -r '.error.message // "Unexpected response from VirusTotal."')
                echo "Error scanning file: $error"
                exit
            end
        end
        # echo "Scan URL: $url"
        if test "$url" = "null"
            echo "Error retrieving scan URL."
            exit
        end

        set anstatus ""
        for attempt in (seq 1 20)
            set report (curl -s --request GET \
            --url $url \
            --header 'accept: application/json' \
            --header "x-apikey: $APIKEY" | string collect)
        set anstatus (printf '%s\n' "$report" | jq -r '.data.attributes.status')
        echo "Status: $anstatus Please wait..."
        if test "$anstatus" = "completed"
        break
        end
        sleep 20
    end
    set sha256 (printf '%s\n' "$report" | jq -r '.meta.file_info.sha256')
    if test "$anstatus" != "completed"
        echo "Analysis did not complete in time. Check later: https://www.virustotal.com/gui/file/$sha256"
        exit
    end
    set sha256 (printf '%s\n' "$report" | jq -r '.meta.file_info.sha256')
    set rfile "vt_report_"(basename "$fpath")".txt"
    begin
        echo "File: $fpath"
        echo "SHA-256: $sha256"
        echo "Report URL: https://www.virustotal.com/gui/file/$sha256"
        echo ""
        printf '%s\n' "$report" | jq -r '.data.attributes.stats | to_entries[] | " \(.key): \(.value)"'
        echo ""
        echo "Engines that flagged the file as malicious or suspicious: (if it is empty, zero engines flagged the file)"
        printf '%s\n' "$report" | jq -r '.data.attributes.results | to_entries[] | select(.value.category == "malicious" or .value.category == "suspicious") | " \(.value.engine_name) [\(.value.category)]: \(.value.result // "n/a")"'
    end > ~/$rfile
    printf '%s\n' "$report" | jq '.data.attributes.stats'
    echo "Report saved to ~/$rfile"
case "2"
    read -P "Enter the SHA256 hash of the file: " fhash
    set report (curl -sS --request GET  \
    --url https://www.virustotal.com/api/v3/files/$fhash \
    --header 'accept: application/json' \
    --header "x-apikey: $APIKEY" | string collect)
    if printf '%s\n' "$report" | jq -e '.error' > /dev/null 2>&1
        echo "Error fetching report:"
        printf '%s\n' "$report" | jq -r '.error.message'
        exit
    end
    set rfile "vt_report_"$fhash".txt"
    begin
        echo "SHA-256: $fhash"
        echo "Report URL: https://www.virustotal.com/gui/file/$fhash"
        echo ""
        echo "File statistics:"
        printf '%s\n' "$report" | jq -r '.data.attributes.last_analysis_stats | to_entries[] | " \(.key): \(.value)"'
        echo ""
        echo "Engines that flagged the file as malicious or suspicious: (if it is empty, zero engines flagged the file)"
        printf '%s\n' "$report" | jq -r '.data.attributes.last_analysis_results | to_entries[] | select(.value.category == "malicious" or .value.category == "suspicious") | " \(.value.engine_name) [\(.value.category)]: \(.value.result // "n/a")"'
    end > ~/$rfile
    printf '%s\n' "$report" | jq '.data.attributes.last_analysis_stats'
    set rfilepath (realpath ~/$rfile)
    echo "Report saved to $rfile"
case "3"
    read -P "Enter the URL to check: " url
    set url1 (curl -sS --request POST \
        --url https://www.virustotal.com/api/v3/urls \
        --header 'accept: application/json' \
        --header 'content-type: application/x-www-form-urlencoded' \
        --header "x-apikey: $APIKEY" \
        --data-urlencode "url=$url" | string collect)
    set scanurl (printf '%s\n' "$url1" | jq -r '.data.links.self // empty')
    if test -z "$scanurl"
    echo "Error submitting URL:"
    printf '%s\n' "$url1" | jq -r '.error.message // .'
    exit
    end
    set anid (printf '%s\n' "$url1" | jq -r '.data.id')
    set urlhash (string split -f2 '-' $anid)
    # echo "URL: $scanurl"

    set anstatus ""
    for attempt in (seq 1 20)
        set report (curl -sS --request GET \
        --url $scanurl \
        --header 'accept: application/json' \
        --header "x-apikey: $APIKEY" | string collect)
        set anstatus (printf '%s\n' "$report" | jq -r '.data.attributes.status // empty')
echo "Status: $anstatus Please wait..."
    if test "$anstatus" = "completed"
    break
    end
    sleep 20
    end
    if test "$anstatus" != "completed"
    echo "Analysis did not complete in time. Check later: https://www.virustotal.com/gui/url/$urlhash"
    exit
end
set rfile "vt_report_url_"$urlhash".txt"
begin
    echo "URL: $url"
    echo "Report URL: https://www.virustotal.com/gui/url/$urlhash"
    echo ""
    printf '%s\n' "$report" | jq -r '.data.attributes.stats | to_entries[] | " \(.key): \(.value)"'
    echo " "
    echo "Engines that flagged the URL as malicious or suspicious: (if it is empty, zero engines flagged the URL)"
    printf '%s\n' "$report" | jq -r '.data.attributes.results | to_entries[] | select(.value.category == "malicious" or .value.category == "suspicious") | " \(.value.engine_name) [\(.value.category)]: |(.value.result // "n/a")"'
    end > ~/$rfile
    printf '%s\n' "$report" | jq '.data.attributes.stats'
echo "Report saved to ~/$rfile"


case "q"
    exit
case '*'
    echo "Invalid option."
    exit
end