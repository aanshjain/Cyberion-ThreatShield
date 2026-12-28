# Threat Hunt 03: Executable Content Disguised as Benign HTTP Resources

## 1. Hunt Overview

**Dataset:** CTU-13 Botnet-42 Neris HTTP metadata
**Records analysed:** 786
**Date represented:** 10 August 2011
**Hypothesis:** HTTP responses may contain executable files even when the requested URI uses a non-executable extension.

## 2. Objective

Identify HTTP records where file-type metadata identifies an executable while the requested URI does not end in `.exe`.

This hunt investigates potential executable masquerading and suspicious file-transfer behaviour.

## 3. Methodology

The investigation used the following fields:

- `timestamp`
- `domain`
- `server_ip`
- `uri`
- `method`
- `response_type`
- `magic_extension`
- `is_executable`
- `is_binary`
- `sha256`

The URI extension was extracted from the URL path, excluding query parameters.

A record was considered an executable-disguise indicator when:

1. `is_executable` equals 1.
2. `magic_extension` equals `EXE`.
3. The URI extension is not `exe`.

## 4. Findings

A total of 786 HTTP records were analysed.

- 13 records contained executable indicators.
- 7 executable records used non-EXE URI extensions.
- 6 executable records used `.exe` URI extensions.

Examples:

| Domain | URI | Detected type |
|---|---|---|
| ii.ebatmoyhuy.com | /rus.php | EXE |
| hn.yigeyuming.com:82 | /hn.gif | EXE |
| nocomcom.com | /kx4.txt | EXE |
| 61.147.99.179:81 | /gggg_r.jpg | EXE |
| 88.perfectexe.com:88 | /bd.jpg | EXE |

## 5. Detection Result

The custom detector identified exactly 7 executable-disguise indicators.

Output:

`threat_hunting/http_executable_disguise_alerts.csv`

All 786 records were processed.

## 6. MITRE ATT&CK Context

**Primary technique:** T1036 - Masquerading
**Related technique:** T1105 - Ingress Tool Transfer

The observed file-type and URI-extension mismatch is consistent with masquerading behaviour.

However, the metadata does not independently establish that the files were successfully delivered to an endpoint, executed, or used for malicious purposes.

T1105 is relevant as an investigative hypothesis because the records describe HTTP responses containing executable content. Endpoint confirmation is unavailable.

## 7. Limitations

- The dataset contains HTTP metadata rather than complete endpoint execution telemetry.
- File-type classification does not establish maliciousness.
- The selected records do not establish whether a victim executed the downloaded files.
- The dataset represents one historical capture scenario.
- No external reputation or malware-sandbox verdict is claimed.

## 8. Conclusion

The hunt identified seven HTTP records in which executable content was represented by non-EXE URI extensions.

These observations warrant investigation and demonstrate the value of comparing requested resource names with detected file types.

The findings should be treated as suspicious indicators, not confirmed endpoint compromise.
