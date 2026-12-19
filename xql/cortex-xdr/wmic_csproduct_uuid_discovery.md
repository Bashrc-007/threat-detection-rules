# Hardware UUID discovery via `wmic csproduct get UUID`

**ATT&CK:** T1082 System Information Discovery
**Hypothesis:** stealers, loaders, and botnet clients fingerprint the victim with the SMBIOS UUID to build a unique bot ID.

```sql
config case_sensitive = false
| config timeframe = 30d
| dataset = xdr_data
| filter event_type = ENUM.PROCESS
      and action_process_image_command_line contains "csproduct"
      and action_process_image_command_line contains "uuid"
| fields _time, agent_hostname, agent_ip_addresses, causality_actor_process_image_path,
         actor_process_image_name, actor_process_image_command_line,
         action_process_image_name, action_process_image_command_line
| dedup agent_hostname, actor_process_image_name, action_process_image_command_line
```

**Triage:** inventory and asset-management agents run this legitimately. Focus on parents running from
`%AppData%`, `%Temp%`, `\Users\Public\`, or unsigned binaries, and on executions followed by outbound connections.
