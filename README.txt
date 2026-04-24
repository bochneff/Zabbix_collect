# Zabbix network collector

## What it does
This module logs in to a network device over SSH, runs vendor/profile-specific commands,
extracts metrics and returns them to Zabbix.

Zabbix stores the values itself; the script can also write a local JSONL spool for raw history.

## Files
- `zbx_netcollector.py` - collector script
- `netcollector_profiles.json` - profiles with commands and regex
- `zabbix_examples.txt` - example Zabbix configuration snippets

## Recommended deployment
Best for Zabbix server/proxy external checks.

## Basic test
```bash
export NETCOLLECTOR_USER=monitor
export NETCOLLECTOR_PASS='secret'
python3 zbx_netcollector.py --device 10.10.10.1 --profile cisco_ios_like --metric bulk
python3 zbx_netcollector.py --device 10.10.10.1 --profile cisco_ios_like --metric cpu
```

## Notes
- The starter `cisco_ios_like` profile is intentionally conservative. Adjust commands and regex to your exact firmware.
- For Eltex, ViPNet, SNR or Cisco variants, create a separate profile entry instead of changing the core script.
