# Data dictionary

## Sampling & full-stream rule (all 23 captures)

At ingestion (`src/ingest/pipeline.py --max-flows 200000 --seed 42`), each `.conn.log.labeled` stream inside
`data/raw/iot_23_datasets_small.tar.gz` is read once in full:
- **10 captures** with `<= 200,000` flows (`Honeypot-4-1`, `Honeypot-5-1`, `Honeypot-7-1`, `3-1`, `8-1`, `20-1`, `21-1`, `34-1`, `42-1`, `44-1`) are loaded **100% full**.
- **13 captures** with `> 200,000` flows (`1-1`, `7-1`, `9-1`, `17-1`, `33-1`, `35-1`, `36-1`, `39-1`, `43-1`, `48-1`, `49-1`, `52-1`, `60-1`) are uniformly sampled down to **200,000 flows** using **Algorithm L reservoir sampling (`seed=42`)**.
- Exact per-capture totals, label counts, `conn_state` counts, per-minute counters, top talkers, and malicious destination ports are computed across **all 325,309,946 raw flow lines** during that single streaming pass.

## MongoDB database `iot23`

### Collection `flows` (one document per stored cleaned flow)

Contains **2,802,765** documents total: 100% of flows for the 10 full captures and a 200,000-flow Algorithm L uniform sample for each of the 13 sampled captures.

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

### Collection `captures` (provenance, sampling representativeness & quality report, `_id` = `capture_id`)

- Provenance: `source_file`, `sha256` (full stream), `size_bytes`, `ingested_at`.
- Sampling & representativeness: `sampled` (`bool`), `source_flows` (`int`, exact raw flow lines in source stream), `lines_seen`, `inserted` (`int`, documents stored in `flows`), `sampling_fraction` (`float`, `inserted / source_flows`), `sample_method` (`"full"` or `"reservoir_L"`), `sample_seed` (`42` when sampled, else `null`), `source_labels` (`{Malicious, Benign}` exact full-stream counts), `source_conn_states` (`[{conn_state, flows, malicious}]` exact full-stream breakdown), `labels` (`{Malicious, Benign}` sample counts).
- Quality & sample stats: `rejected_total`, `reject_reasons`, `label_case_fixed`, `ts_min`, `ts_max`, `detailed_labels` (from `flows`), `protocols` (from `flows`), `null_rate` (per field, from `flows`), `seconds`, `flows_per_second`.

### Exact full-stream aggregate collections (indexed on `capture_id`)

Computed during the single pass over all 325,309,946 raw flows and consumed by Redis backfill:
- `exact_minutes`: `{capture_id, minute, flows, malicious, bytes}` — exact per-minute counters from the full stream.
- `exact_talkers`: `{capture_id, src_ip, flows, malicious}` — exact source-host flow and malicious counts from the full stream.
- `exact_mal_ports`: `{capture_id, dst_port, flows}` — exact malicious destination-port counts from the full stream.

### Collection `rejects` (up to 1,000 samples per capture)

`capture_id`, `line_no`, `reason`, `detail`.
Reasons: `parse_error`, `unknown_label`, `invalid_port`, `invalid_timestamp`, `negative_value`, `duplicate_uid`.

### Indexes (`make indexes`)

`(capture_id, ts)`, `label`, `detailed_label`, `src_ip`, `dst_ip`, `dst_port` on `flows`; `capture_id` on `exact_minutes`, `exact_talkers`, `exact_mal_ports`.

## Neo4j (from `iot23.flows`: complete for 10 full captures, from 200k sample for 13 sampled captures)

- Node `(:Host {uid, ip, capture_id})`; `uid = "<capture_id>|<ip>"` with a uniqueness constraint.
- Relationship `(:Host)-[:COMMUNICATES_WITH {flows, malicious_flows, bytes, protocols, dst_ports, n_dst_ports,
  first_ts, last_ts}]->(:Host)`; one per (capture, source, destination) present in `iot23.flows`; `dst_ports` keeps at most 10 ports.
- Because the 13 largest captures are sampled at 200,000 flows in `iot23.flows`, graph degrees (`out_degree`, `in_degree`) and edge flow counts for those 13 captures are **sample-based** ("from sample").

## Redis (prefix `iot` — exact full-stream counts)

Backfilled from `exact_minutes`, `exact_talkers`, and `exact_mal_ports`, and validated against `captures.source_flows` and `captures.source_labels["Malicious"]`:

| Key | Type | Content |
|---|---|---|
| `iot:min:{capture}:{epoch_minute}` | hash | Exact `flows`, `malicious`, `bytes` for that minute |
| `iot:minutes:{capture}` | sorted set | Index of minutes (member and score = epoch minute) |
| `iot:talkers:{capture}` | sorted set | Source IP -> exact flow count |
| `iot:talkers_mal:{capture}` | sorted set | Source IP -> exact malicious flow count |
| `iot:ports_mal:{capture}` | sorted set | Destination port -> exact malicious flow count |
| `iot:talkers:all` | sorted set | `capture|ip` -> exact flow count (global ranking across all 325.3M source flows) |
| `iot:captures` | set | Loaded captures |

### Live replay keys (written by `make replay`)

Live replay streams events in time order from `iot23.flows`. In the dashboard, **Live replay is restricted to the 10 fully loaded captures** so sliding-window inter-arrival gaps and fan-out thresholds reflect true un-thinned traffic (`replay.py` emits a warning if run on a sampled capture via CLI).

| Key | Type | Content |
|---|---|---|
| `iot:stream:{capture}` | stream | Replayed flows (ts, src, dst, port, mal, bytes), consumed by group `detectors` |
| `iot:live:{capture}:stats` | hash | State, total, processed, speed, window_s, threshold |
| `iot:live:{capture}:min:{minute}` | hash | Live flows / malicious / bytes for the minute |
| `iot:live:{capture}:minutes` | sorted set | Index of live minutes |
| `iot:live:{capture}:win:{src}` | sorted set | Destinations seen from `src` in the sliding window (score = capture time) |
| `iot:live:{capture}:alerts` | sorted set | Source host -> peak number of distinct destinations in the window |
| `iot:live:{capture}:alert_info` | hash | Source host -> capture time of its first alert |

## ML feature table (`data/features/flows_features.parquet`)

Contains **2,802,765** rows (10 full captures + 200,000-flow uniform samples for the 13 sampled captures):
- Identifiers (never model inputs): `capture_id`, `uid`, `ts`, `src_ip`, `dst_ip`, `label`, `detailed_label`.
- Flow features: `duration`, `orig_bytes`, `resp_bytes`, `missed_bytes`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`,
  `resp_ip_bytes`, `dst_port`, `proto`, `conn_state`, `service`, `hist_len` (length of `history`).
  Training adds `payload_unknown` (1 when `duration` is missing) and fills missing numbers with -1.
- Graph features (Neo4j, no label information; **from sample** for the 13 sampled captures): `src_out_degree`, `src_in_degree`, `dst_in_degree`.
- Target: `y` = 1 for malicious, 0 for benign.
