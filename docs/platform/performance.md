# Performance of the platform

Measured with `make load` on an Apple M3 laptop (8 processors, macOS, SSD) with go1.26.12 on 27 December 2026. The test starts a server of its own in an empty directory, delivers invented logs over HTTP and uses the dashboard's interface as people would. **The sender runs on the same machine** and takes processor time from the server. The server listens on a loopback address with TLS switched off, so the cost of TLS is not in the numbers.

## Steady load

A mix of SSH, web, firewall and application events, 20 seconds for each row. 70 of 100 records are lines of a web access log, 10 are SSH logins, 10 are firewall messages and 10 are JSON events of an application. Four senders deliver ten times a second, compressed with gzip, each with an `Idempotency-Key`: at 1,000 events a second a delivery holds 25 records, at 10,000 it holds 250. "Processors used" is the processor time of the server process for each second, and "Memory" is the memory that it holds at the end of the row.

| Events a second | Processed a second | Delay, middle | 95% | 99% | Processors used | Memory |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 999 | under 25 ms | under 25 ms | under 50 ms | 0.2 | 186 MB |
| 5,000 | 4,999 | under 50 ms | under 100 ms | under 100 ms | 0.6 | 393 MB |
| 10,000 | 9,999 | under 100 ms | under 250 ms | under 250 ms | 0.9 | 538 MB |

The delay is the time from the arrival of a record until it was decoded, matched, correlated and stored. Nothing was waiting at the end of a row.

## A flood

200,000 events at once were accepted and safe on the disk after 0.4 seconds, and all processed after 8.6 seconds. That is **23,355 events a second** with 1.9 processors and 685 MB of memory. In three other runs with 200,000 to 400,000 events it was 20,168 to 27,899. A run while other programs were busy on the laptop reached 15,587.

The flood came from so many different addresses that a rule had to forget 10,000 groups before their time was over. The server reported this by itself, as it should.

## People at the same time

20 people open pages one after the other, with pauses of 0.2 seconds at most, while 1,000 events arrive in a second and 540,000 are stored:

| Page | Middle | 95% | 99% |
|---|---:|---:|---:|
| Overview | 0.9 ms | 1.9 ms | 6.3 ms |
| Incidents | 0.4 ms | 0.6 ms | 4.9 ms |
| Alerts | 0.4 ms | 0.8 ms | 5.0 ms |
| Latest events | 1.5 ms | 3.1 ms | 28 ms |
| Events of one address | 0.4 ms | 3.1 ms | 22 ms |
| **Search for a text** | **3.0 s** | **4.5 s** | **4.6 s** |
| Rules | 1.5 ms | 4.0 ms | 8.4 ms |
| System health | 0.5 ms | 5.3 ms | 57 ms |

A search for a text reads all events of the chosen time. Alone it looks at about 800,000 events a second; here up to 20 people wanted one at the same time, and only three run at once, so that they do not slow down everything else. Choose a time, a host or an address first.

## Attacks

20 brute-force attacks were hidden in the 1,000 events a second. All were noticed. From the delivery to the alert in the interface it took 6.2 ms in the middle and 97 ms at most.

## Nothing lost

Sent 540,715 records, processed 540,715. The data directory then had 731 MB, or about 1.35 KB for each event including the queue.

## What it does not show

- **Weeks.** The longest run took a few minutes. How a database with a month of events behaves was not measured.
- **Other machines.** A small virtual server with a slow disk will be slower. Run `make load` there.
- **TLS and a network.** Sender and server were on one machine without TLS. Every sign-in and every request over TLS costs more.
- **Many sources.** The senders were four connections that deliver one kind of mix. Thousands of syslog senders or agents were not tried.
- **Your events.** Windows and Kubernetes events are longer, and take more time and space.
- **Other products.** No comparable measurement of Wazuh, CrowdSec or others was made, so there is no claim that Tameng is faster than they are as a platform. Only the [gateway](../benchmark.md#speed) was measured next to CrowdSec and Coraza.

## Repeat it

`make load` takes 15 seconds for each row; add `-each 20s` for the length of the first table.

```sh
make load                                       # about three minutes
go run ./tools/load -rates 2000 -each 10m       # longer, with another rate
go test ./internal/soc/ingest -run xxx -bench Pipeline -benchmem
```
