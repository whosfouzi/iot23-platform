# Data dictionary

## MongoDB database `iot23`

### Collection `flows` (one document per cleaned flow)

| Field | Type | Meaning |
|---|---|---|
| `capture_id` | string | Source capture, e.g. `CTU-IoT-Malware-Capture-3-1` (provenance) |
| `line_no` | int | Line number in the source file |
| `uid` | string | Zeek connection ID (unique per capture after de-duplication) |
| `ts` | double | Start time, Unix epoch seconds |
| `ts_date` | date (UTC) | `ts` as a date, for time bucketing |
| `src_ip`, `src_port` | string, int | Originator (Zeek `id.orig_h`, `id.orig_p`) |
| `dst_ip`, `dst_port` | string, int | Responder (Zeek `id.resp_h`, `id.resp_p`) |
| `proto` | string | `tcp`, `udp`, `icmp` |
| `service` | string/null | Detected application protocol (`dns`, `http`, ...) |
| `duration` | double/null | Connection duration in seconds |
| `orig_bytes`, `resp_bytes` | int/null | Payload bytes sent by originator / responder |
| `conn_state` | string | Zeek connection state (`S0` no reply, `SF` normal close, `REJ`, `OTH`, ...) |
| `local_orig`, `local_resp` | bool/null | Whether the endpoint is local (mostly unset) |
| `missed_bytes` | int | Bytes missed by the capture |
| `history` | string/null | Zeek connection-history flags |
| `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes` | int | Packet and IP-level byte counts |
| `tunnel_parents` | string/null | Tunnel parents (almost always empty) |
| `label` | string | `Benign` or `Malicious` (case-normalised) |
| `detailed_label` | string/null | e.g. `PartOfAHorizontalPortScan`, `Attack`, `C&C`; null for benign |
| `is_malicious` | bool | `label == "Malicious"` |

`-` and `(empty)` in the raw logs become `null`. A literal `0` stays `0`.

### Collection `captures` (provenance + quality report, `_id` = `capture_id`)

`source_file`, `sha256`, `size_bytes`, `ingested_at`, `lines_seen`, `inserted`, `sampled`, `sample_method`,
`sample_rate`, `source_labels`, `rejected_total`, `reject_reasons`, `label_case_fixed`, `ts_min`, `ts_max`,
`labels`, `detailed_labels`, `protocols`, `null_rate` (per field), `seconds`, `flows_per_second`.

### Collection `rejects` (up to 1,000 samples per capture)

`capture_id`, `line_no`, `reason`, `detail`.
Reasons: `parse_error`, `unknown_label`, `invalid_port`, `invalid_timestamp`, `negative_value`, `duplicate_uid`.

### Indexes (`make indexes`)

`(capture_id, ts)`, `label`, `detailed_label`, `src_ip`, `dst_ip`, `dst_port`.

## Neo4j

- Node `(:Host {uid, ip, capture_id})`; `uid = "<capture_id>|<ip>"` with a uniqueness constraint.
- Relationship `(:Host)-[:COMMUNICATES_WITH {flows, malicious_flows, bytes, protocols, dst_ports, n_dst_ports,
  first_ts, last_ts}]->(:Host)`; one per (capture, source, destination); `dst_ports` keeps at most 10 ports.

## Redis (prefix `iot`)

| Key | Type | Content |
|---|---|---|
| `iot:min:{capture}:{epoch_minute}` | hash | `flows`, `malicious`, `bytes` for that minute |
| `iot:minutes:{capture}` | sorted set | index of minutes (member and score = epoch minute) |
| `iot:talkers:{capture}` | sorted set | source IP -> flow count |
| `iot:talkers_mal:{capture}` | sorted set | source IP -> malicious flow count |
| `iot:ports_mal:{capture}` | sorted set | destination port -> malicious flow count |
| `iot:talkers:all` | sorted set | `capture|ip` -> flow count (global ranking) |
| `iot:captures` | set | loaded captures |

### Live replay keys (written by `make replay`)

| Key | Type | Content |
|---|---|---|
| `iot:stream:{capture}` | stream | replayed flows (ts, src, dst, port, mal, bytes), consumed by group `detectors` |
| `iot:live:{capture}:stats` | hash | state, total, processed, speed, window_s, threshold |
| `iot:live:{capture}:min:{minute}` | hash | live flows / malicious / bytes for the minute |
| `iot:live:{capture}:minutes` | sorted set | index of live minutes |
| `iot:live:{capture}:win:{src}` | sorted set | destinations seen from `src` in the sliding window (score = capture time) |
| `iot:live:{capture}:alerts` | sorted set | source host -> peak number of distinct destinations in the window |
| `iot:live:{capture}:alert_info` | hash | source host -> capture time of its first alert |

## ML feature table (`data/features/flows_features.parquet`)

- Identifiers (never model inputs): `capture_id`, `uid`, `ts`, `src_ip`, `dst_ip`, `label`, `detailed_label`.
- Flow features: `duration`, `orig_bytes`, `resp_bytes`, `missed_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`,
  `resp_ip_bytes`, `dst_port`, `proto`, `conn_state`, `service`, `hist_len` (length of `history`).
  Training adds `payload_unknown` (1 when `duration` is missing) and fills missing numbers with -1.
- Graph features (Neo4j, no label information): `src_out_degree`, `src_in_degree`, `dst_in_degree`.
- Target: `y` = 1 for malicious, 0 for benign.
