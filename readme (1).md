# whitehat-penetration-automation

Consumes a `scan.json` produced by whitehat-pentester and drives the
exploitation chain: harvest credentials, replay them, land a shell, then
generate post-exploitation.

## Dependencies

    sudo apt install -y python3 curl unzip sqlmap hydra sshpass redis-tools
    sudo gem install wpscan git-dumper

Only python3 is required. Steps whose tool is missing are skipped and logged.

## Install

    chmod +x whpa
    sudo install -m 0755 whpa /usr/local/bin/whpa

## Use

    whp scan https://target.tld --full
    whpa plan whp-results/target.tld-*/scan.json     # dry run, ordered plan
    whpa run  whp-results/target.tld-*/scan.json     # confirm each step
    whpa run  whp-results/target.tld-*/scan.json --auto
    whpa report whp-results/target.tld-*/scan.json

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