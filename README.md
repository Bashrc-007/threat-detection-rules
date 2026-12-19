# threat-detection-rules

![validate-rules](https://github.com/Bashrc-007/threat-detection-rules/actions/workflows/validate.yml/badge.svg)

Detection content from my malware analysis and threat hunting work: **YARA** for files, **Sigma** for
SIEM-agnostic log detections, and **XQL** hunts for Palo Alto Cortex XDR.

Every YARA rule is compiled with `error_on_warning` and every Sigma rule is checked and converted to
Splunk SPL in CI, so nothing in `main` is broken.

## Rule index

### YARA

| Rule | Family / technique | ATT&CK | Status | Credit |
|---|---|---|---|---|
| [`WEBSHELL_ChinaChopper_PHP_ASPX`](yara/webshells/webshell_china_chopper.yar) | China Chopper webshell | T1505.003 | stable | Adapted from FireEye/Mandiant |
| [`WEBSHELL_GIF_Backdoor_PHP`](yara/webshells/webshell_gif_backdoor_php.yar) | PHP webshell behind a GIF89a header | T1505.003, T1027 | experimental | Original |
| [`MINER_Win64_CPUMiner_OPT_GR`](yara/coinminers/miner_win64_cpuminer_gr.yar) | cpuminer-opt-gr Win64 coin miner | T1496 | stable | Original |
| [`PUA_NSIS_HEUR_AGEN_Aquarius`](yara/droppers/pua_nsis_heur_agen_aquarius.yar) | NSIS installer flagged HEUR-AGEN | — | hunting-only | Original |
| [`M_APT_VIRTUALPITA_1..4`](yara/linux/apt_virtualpita_mandiant.yar) | VIRTUALPITA ESXi backdoor (UNC3886) | T1505, T1205 | stable | **Mandiant** (unchanged) |

### Sigma

| Rule | ATT&CK | Level |
|---|---|---|
| [Suspicious LSASS memory dump via comsvcs.dll](sigma/windows/proc_creation_win_lsass_dump_comsvcs.yml) | T1003.001 | high |
| [RMM tool execution](sigma/windows/proc_creation_win_rmm_tool_execution.yml) | T1219 | medium (hunting) |

### Cortex XDR XQL hunts

| Hunt | ATT&CK |
|---|---|
| [IoC sweep: hashes and C2 domains](xql/cortex-xdr/ioc_sweep_hash_domain.md) | intel-driven |
| [Executables written by web browsers](xql/cortex-xdr/browser_dropped_executables.md) | T1204.002, T1105 |
| [Hardware UUID discovery via wmic](xql/cortex-xdr/wmic_csproduct_uuid_discovery.md) | T1082 |

## Usage

```bash
# Scan a directory with all YARA rules
yara -r yara/webshells/webshell_china_chopper.yar /var/www/

# Convert Sigma to Splunk SPL
pip install sigma-cli pysigma-backend-splunk
sigma convert -t splunk --without-pipeline sigma/windows/
```

## Conventions

- **Naming:** `CATEGORY_Family_Variant` (`WEBSHELL_`, `MINER_`, `PUA_`, ...). Third-party rules keep their original names.
- **Status:** `stable` = tuned and low-noise · `experimental` = works on known samples, needs wider testing · `hunting-only` = expect false positives, use for retro-hunts.
- **Language:** a hit means **Suspicious** until it is confirmed by analysis or incident response.

## Related

- [threat-hunting-playbooks](https://github.com/Bashrc-007/threat-hunting-playbooks): the hunts these rules come from
- [ioc2hunt](https://github.com/Bashrc-007/ioc2hunt): turn raw IoCs into SPL / KQL / XQL sweeps

## License

MIT for original content. Third-party rules remain under their authors' terms (see the Credit column).
