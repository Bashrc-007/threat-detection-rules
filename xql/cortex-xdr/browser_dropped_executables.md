# Executables written to disk by a web browser

**ATT&CK:** T1204.002 User Execution: Malicious File · T1105 Ingress Tool Transfer
**Hypothesis:** initial-access payloads (fake updates, ClickFix / SEO-poisoning lures) land as PE files written by a browser process.

```sql
config case_sensitive = false
| config timeframe = 7d
| dataset = xdr_data
| filter event_type = ENUM.FILE
      and actor_process_image_name in ("chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe")
      and action_file_extension in ("exe", "dll", "scr", "msi")
| fields _time, agent_hostname, agent_ip_addresses, actor_process_image_name,
         action_file_name, action_file_path, action_file_sha256, action_file_size
| comp count() as writes, count_distinct(agent_hostname) as hosts by action_file_sha256, action_file_name
| sort asc hosts
```

**Triage:** start with the **rarest** hashes (low `hosts`). Check signer and prevalence, and whether the file was
executed afterwards (`action_process_image_sha256` matches). Common software installers will dominate the top
of the list; allowlist them by signer.
