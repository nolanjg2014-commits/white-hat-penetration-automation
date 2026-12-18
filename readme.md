# whitehat-penetration-automation

Consumes a `scan.json` produced by whitehat-pentester and drives the
exploitation chain: harvest credentials, replay them, land a shell, then
generate post-exploitation.

## Dependencies

   sudo apt install -y python3 curl unzip sqlmap hydra sshpass redis-tools
Only python3 is required. Steps whose tool is missing are skipped and logged.

## Install

extract all the files from the zip and upload the folder to Linux files
than go to Linux terminal and runs this command:cd ~/whpa make sure the folder is name whpa then run ls to make sure your in the right place
it should say whps.py and readme (1).md ..

## Use

    python3 whpa.py plan whp-results/example.com-*/scan.json #it shows you the plan and you can make sure you want to proceed 
    python3 whpa.py run whp-results/example.com-*/scan.json --auto # actually runs the attack may take a while

## Attack order

1. Credential-less theft — .env, .git history, SQL dumps, backup archives, actuator
2. Unauthenticated services — Redis, MongoDB, Elasticsearch, anonymous FTP
3. Injection — sqlmap databases, dump, --os-shell
4. LFI — read configs and .env through the traversal
5. WordPress — enumerate users, brute force, log in
6. Credential replay — every harvested pair against SSH, FTP, and admin panels
7. Shell acquisition — theme editor, file upload
8. Post-exploitation — privesc recon script

Every step is recorded with a timestamp and outcome in `pentest.md`, along with
the full credential table, shells, and loot paths.

## Access levels reported

`none` → `data exposure` → `authenticated` → `web shell` → `shell-capable credentials`

## Notes

Automation is best-effort. sqlmap, wpscan, and hydra runs can take 20+ minutes
each. Review `exploit.sh` from the scan first if you want to steer manually.

Authorized testing only.
