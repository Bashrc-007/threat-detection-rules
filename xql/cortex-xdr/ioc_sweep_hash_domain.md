# IoC sweep: file hashes and C2 domains

**ATT&CK:** depends on intel (typically T1105 Ingress Tool Transfer, T1071 Application Layer Protocol)
**Use when:** a threat report gives you SHA256 hashes and C2 domains and you need a fast presence check across endpoint telemetry.

```sql
config case_sensitive = false
| config timeframe = 30d
| dataset = xdr_data
| filter action_file_sha256 in ("<sha256_1>", "<sha256_2>")
      or action_module_sha256 in ("<sha256_1>", "<sha256_2>")
      or action_process_image_sha256 in ("<sha256_1>", "<sha256_2>")
      or dns_query_name ~= "(^|[.])(c2-domain-1[.]com|c2-domain-2[.]net)$"
      or action_external_hostname ~= "(^|[.])(c2-domain-1[.]com|c2-domain-2[.]net)$"
| fields _time, agent_hostname, agent_ip_addresses, causality_actor_process_image_path,
         actor_process_image_path, action_file_path, action_module_path,
         action_file_sha256, action_module_sha256, dns_query_name, action_external_hostname
| sort desc _time
```

**Triage:** for each hit, check whether the causality chain explains the event (a security tool downloading
the sample for analysis, for example). An IoC hit alone is **Suspicious**. Escalate to IR once execution or C2 is confirmed.

> Tip: generate this query straight from a raw IoC list with [ioc2hunt](https://github.com/Bashrc-007/ioc2hunt).
