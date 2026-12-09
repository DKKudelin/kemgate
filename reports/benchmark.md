# PQ TLS: ограниченный нагрузочный эксперимент

Linux, локальная Docker-сеть, 0.5 CPU на gateway и backend. Это лабораторный baseline, не production SLA.

Значения — медиана результатов отдельных прогонов. p95 — медиана p95 прогонов, не объединённый квантиль.

| Профиль | Группа | Режим | Параллельность | req/s | p50 HTTP, мс | p95 HTTP, мс | p95 TLS, мс |
|---|---|---|---:|---:|---:|---:|---:|
| compat | X25519 | keepalive | 1 | 206.7 | 3.74 | 9.74 | — |
| compat | X25519 | keepalive | 8 | 289.6 | 22.61 | 60.74 | — |
| compat | X25519 | new | 1 | 115.1 | 7.69 | 14.71 | 4.54 |
| compat | X25519 | new | 8 | 180.7 | 39.81 | 78.62 | 46.58 |
| compat | X25519MLKEM768 | keepalive | 1 | 192.9 | 3.55 | 11.95 | — |
| compat | X25519MLKEM768 | keepalive | 8 | 278.1 | 21.21 | 66.85 | — |
| compat | X25519MLKEM768 | new | 1 | 101.1 | 8.50 | 17.49 | 5.72 |
| compat | X25519MLKEM768 | new | 8 | 106.6 | 75.53 | 128.95 | 63.17 |
| strict | X25519MLKEM768 | keepalive | 1 | 213.5 | 3.33 | 9.23 | — |
| strict | X25519MLKEM768 | keepalive | 8 | 251.4 | 28.19 | 66.34 | — |
| strict | X25519MLKEM768 | new | 1 | 103.6 | 8.23 | 20.51 | 6.58 |
| strict | X25519MLKEM768 | new | 8 | 142.7 | 51.77 | 102.15 | 51.53 |

Каждый запрос создаёт новое PQ TLS-соединение gateway → backend. Keep-alive относится только к клиент → gateway.
TLS tickets/resumption отключены; keep-alive не является возобновлением TLS-сессии.
Для новых соединений TLS latency включает handshake; HTTP latency включает оба сетевых участка и обработку ответа.
CPU-счётчики включают прогрев и запуск клиента; memory_peak относится ко времени жизни всего стенда.
Низкий локальный RTT и CPU quota не позволяют перенести цифры на WAN, другие CPU или большие ответы.

## Host contention during this reference series

A [single host sample](reference/host-environment.json) taken during this run
recorded load averages 12.48 / 10.17 / 8.05 on 6 affinity-visible CPUs and CPU
pressure `some avg10=40.19`. It is one sample, not the full measurement window.
These observations indicate host CPU contention; they do not establish the
cause of every latency difference. This series must not be used as a controlled
performance comparison with the earlier 0.3.1 measurements. All successful and
failed requests are still included under the original measurement rules.
