# AGENTS.md — HTTP-прокси с очередью для llama.cpp (Rust, std only)

> Инструкция для AI-агентов и разработчиков. Все требования ниже обязательны.
> Язык кода и идентификаторов — английский; комментарии и документация — по усмотрению.

## 1. Цель проекта

Синхронный HTTP/1.1 reverse-proxy на чистом Rust `std` (без внешних crates),
стоящий перед локальным сервером llama.cpp. Прокси:

1. принимает HTTP-запрос от клиента;
2. опрашивает `http://127.0.0.1:LCPP_PORT/metrics` llama.cpp;
3. если на llama.cpp нет нагрузки (выполняющихся + отложенных запросов `< LCPP_NPARALLEL`) —
   прозрачно проксирует запрос на `LCPP_PORT`;
4. если нагрузка есть — кладёт запрос в очередь (RAM), удерживает соединение клиента
   и стримит ответ после фактической отправки запроса в llama.cpp;
5. в persistent-режиме (`PERSISTENT=true`) очередь дополнительно пишется в WAL-файл
   с логикой, сходной с WAL PostgreSQL (LSN, CRC, fsync, replay, truncation).

## 2. Жёсткие ограничения

- **Только `std`**: `std::net`, `std::io`, `std::thread`, `std::sync`, `std::fs`, `std::time`, `std::collections`.
  Запрещены все внешние зависимости (no `tokio`, no `hyper`, no `serde`, no `clap`, no `anyhow`, no `thiserror`).
  `Cargo.toml` не содержит секции `[dependencies]`.
- **Edition 2024**, `rust-version = "1.85"`:
  https://doc.rust-lang.org/edition-guide/editions/edition2024.html
- `#![deny(unsafe_code)]` на уровне crate. `unsafe` запрещён полностью (CRC32 и парсинг
  реализуются в safe Rust).
- Запрещены `panic!`, `unwrap()`, `expect()` на runtime-пути; только `Result`/`Option`
  и явная обработка. `panic!` допустим только в `main` при невалидном конфиге (fail fast).
- `clippy -- -D warnings` (pedantic) и `rustfmt --check` обязаны проходить:
  https://rust-lang.github.io/rust-clippy/ , https://rust-lang.github.io/api-guidelines/

## 3. Конфигурация

Читается из переменных окружения, опционально — из файла `config.env` (формат `KEY=VALUE`,
простой парсер без crates). Валидация — при старте; невалидный конфиг → понятная ошибка
и ненулевой код выхода.

| Ключ | Обязательный | Значение по умолчанию | Описание |
|---|---|---|---|
| `PERSISTENT` | да | `false` | `true`/`false`. Включает WAL на диске |
| `LCPP_PORT` | да | — | Порт llama.cpp (туда же берётся `/metrics`) |
| `LCPP_NPARALLEL` | да | — | Порог параллельности llama.cpp; очередь, если `requests_processing + requests_deferred >= LCPP_NPARALLEL` |
| `PROXY_PORT` | да | — | Порт прослушивания прокси |
| `PROXY_BIND` | нет | `127.0.0.1` | Адрес привязки (безопасность по умолчанию — только localhost) |
| `WAL_DIR` | нет | `./wal` | Каталог WAL-файлов |
| `QUEUE_MAX_REQUESTS` | нет | `1024` | Жёсткий предел очереди (RAM) |
| `QUEUE_MAX_BYTES` | нет | `268435456` (256 MiB) | Максимальный суммарный объём тел в очереди |
| `QUEUE_TTL_SECS` | нет | `300` | Время жизни запроса в очереди, затем 504 |
| `METRICS_POLL_MS` | нет | `250` | Период опроса `/metrics` фоновым poller-тредом |
| `MAX_BODY_BYTES` | нет | `16777216` (16 MiB) | Максимальный размер тела входящего запроса |
| `CLIENT_IDLE_TIMEOUT_SECS` | нет | `60` | Таймаут простоя соединения |
| `CLIENT_TOTAL_TIMEOUT_SECS` | нет | `600` | Общий таймаут на ожидание ответа (LLM-генерация долгая) |
| `MAX_CONCURRENT_CONNECTIONS` | нет | `256` | Потолок одновременных соединений (DoS-защита) |

## 4. Контракт llama.cpp `/metrics`

llama.cpp отдаёт Prometheus text format (endpoint включается флагом `--metrics`):
https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md

Парсятся ровно две строки-гейджи (остальной текст игнорируется):

```
llamacpp:requests_processing <N>   # запросы, выполняющиеся сейчас
llamacpp:requests_deferred <N>     # запросы, отложенные внутри llama.cpp
```

Правила:

- Запрос: `GET /metrics HTTP/1.1`, заголовки `Host: 127.0.0.1:LCPP_PORT`,
  `Accept: text/plain`, таймаут 2 с.
- Кэширование: отдельный poller-тред обновляет `Arc<RwLock<MetricsSnapshot>>`
  каждые `METRICS_POLL_MS`; обработчик запросов читает snapshot без блокировок
  на горячем пути.
- **Fail-open при недоступности метрик** (404/501/таймаут/ошибка соединения):
  запрос проксируется напрямую; ошибка метрик логируется. Если и прямой запрос
  не удался — клиенту `502 Bad Gateway`.
- Формат Prometheus может меняться версиями llama.cpp (см. PR
  https://github.com/ggml-org/llama.cpp/pull/17386 и
  https://github.com/ggml-org/llama.cpp/pull/29736): парсер обязан быть
  устойчивым — искать строки по имени метрики, игнорировать `# HELP`/`# TYPE`,
  не ломаться на неизвестных метриках.

## 5. Алгоритм обработки запроса

```
accept -> parse HTTP/1.1 request (with limits, see §7)
       -> security checks (method allow-list, size limits, client allow-list)
       -> read MetricsSnapshot
       -> if processing + deferred < LCPP_NPARALLEL:
              forward to LCPP_PORT, stream response back (hop-by-hop headers per §7)
          else:
              enqueue (RAM always; WAL if PERSISTENT=true)
              -> if queue full or body over limit: 503 Service Unavailable
              -> wait (bounded by CLIENT_TOTAL_TIMEOUT_SECS) for dispatch
              -> dispatcher thread: when snapshot shows capacity, pop FIFO head,
                 forward to LCPP_PORT, stream response to the held client
              -> on TTL/total timeout: 504 Gateway Timeout (request removed from queue)
```

- Очередь строго **FIFO** (`VecDeque`), глобальная, `Arc<Mutex<Queue>>`.
- Каждый элемент очереди: `id` (монотонный `u64`), `lsn` (если WAL), `enqueued_at`,
  метод, путь, заголовки (вектор пар), тело (`Vec<u8>`), ссылка на удержание
  соединения (через `mpsc::Sender<DispatchResult>`).
- Ответ клиента в режиме очереди — **стриминг**: после отправки в llama.cpp
  ответные байты перекачиваются в клиентский `TcpStream` по мере поступления
  (включая `Transfer-Encoding: chunked` и SSE).
- Методы: проксироваться могут только `GET`, `POST`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`;
  остальное — `405 Method Not Allowed`.

## 6. Persistent-режим: WAL (логика, сходная с WAL PostgreSQL)

Ссылка для семантики: https://www.postgresql.org/docs/current/wal.html

### 6.1 Формат записи

Файл `WAL_DIR/wal-<epoch>.log`, append-only. Запись:

```
[ u32 magic = 0x57414C31 ("WAL1") ]
[ u32 format_version = 1 ]
[ u64 lsn ]              // позиция записи в потоке логов, растёт на len
[ u32 record_len ]       // длина payload
[ u32 record_type ]      // 1=ENQUEUE, 2=DISPATCHED, 3=TRUNCATE
[ u64 request_id ]
[ u32 payload_len ]
[ payload: method|path|headers|body, сериализовано length-prefixed]
[ u32 crc32 ]            // CRC-32 (IEEE) по всем байтам записи до checksum
```

- CRC-32 — safe-реализация (табличный, `std` only).
- Перед подтверждением клиенту (в момент enqueue) запись **fsync**-ится
  (`File::sync_all`), как commit в Postgres.
- `DISPATCHED(request_id)` пишется после успешной передачи запроса в llama.cpp.
- `TRUNCATE(up_to_lsn)` — чекпоинт: всё до `up_to_lsn` можно удалить.

### 6.2 Replay при старте

1. Читаем записи по порядку, проверяем magic, version, length, CRC.
2. Первая невалидная запись = конец полезного лога (обрезанный хвост после
   краха) — логируем, игнорируем остаток файла.
3. Перестраиваем RAM-очередь: `ENQUEUE` без соответствующего `DISPATCHED`/`TRUNCATE`
   восстанавливаются в FIFO-порядке; `lsn` и `request_id` продолжаем после максимума.
4. Соединений клиентов после рестарта нет — восстановленные запросы диспатчатся
   фоном, их результаты пишутся в audit-лог (ответ уже некуда стримить).

### 6.3 Truncation / rotation

- Когда файл > 64 MiB или > 10 000 записей: fsync → переписать живые записи
  в новый файл → атомарный `rename` → удалить старый (атомарность по аналогии
  с Postgres checkpoint + segment rotation).
- Периодически (каждые 1000 `DISPATCHED`) пишется `TRUNCATE`, позволяющий
  отбросить обработанный хвост.
- Права: каталог `0700`, файлы `0600` (тела запросов — потенциально чувствительные данные).

## 7. HTTP-корректность и anti-smuggling

Спецификация: RFC 9110–9112 (https://www.rfc-editor.org/rfc/rfc9112).

- Парсер: request line ≤ 8 KiB; ≤ 100 заголовков; каждый заголовок ≤ 8 KiB;
  сумма заголовков ≤ 64 KiB; путь ≤ 8 KiB. Превышение → `413`/`414`/`431`.
- **CRLF-инjection защита**: заголовки с `\r`, `\n`, NUL или не-ASCII-контрольными
  символами отклоняются (`400`).
- **Request smuggling defense** (см. https://portswigger.net/web-security/request-smuggling):
  запрос с одновременным `Content-Length` и `Transfer-Encoding` отклоняется (`400`);
  `Transfer-Encoding` имеет приоритет при наличии; при диспатче из очереди тело
  всегда перекодировано в `Content-Length` (chunked с клиента → CL на upstream),
  что убирает двой-encoding ambiguity.
- Поддержка `Transfer-Encoding: chunked` на входе (декодер до тела).
- Hop-by-hop заголовки (`Connection`, `Keep-Alive`, `Proxy-Authenticate`,
  `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`) не пробрасываются
  как есть: удаляются, `Transfer-Encoding`/`Content-Length` пересчитываются для
  каждого направления.
- `Host` на upstream перезаписывается на `127.0.0.1:LCPP_PORT`.
- Keep-alive: после ответа соединение переиспользуется до таймаута/`Connection: close`.
- HTTP/1.0 принимается без keep-alive; HTTP/2/3 отклоняются (`400` с текстом).
- Ошибки прокси — минимальные страницы без stack traces; на ответы, сгенерированные
  прокси, добавляются: `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.

## 8. Современные стандарты разработки на Rust

- Edition 2024: `unsafe_op_in_unsafe_fn` по умолчанию, `never`-type,
  `unsafe` attributes, новые `impl Trait`-semantics
  (https://blog.rust-lang.org/2024/10/07/Ed-2024.html).
- Ошибки: собственный `enum Error` с ручной реализацией `std::fmt::Display`
  + `std::error::Error` (аналог `thiserror` без crate); `?` на всех уровнях;
  `Box<dyn Error>` только на границе `main`.
- Конкурентность: `std::thread` (accept-тред, poller-тред, dispatcher-тред,
  тред на соединение), `Arc<Mutex<..>>`/`Arc<RwLock<..>>`, `mpsc`-каналы;
  критические секции короче одного системного вызова; никаких блокировок
  во время чтения/записи сокета.
- `#[must_use]` на неблокирующих API, явные lifetimes, `&str`/`&[u8]` на границах
  парсеров, `Vec<u8>` для тел.
- API-гайдлайны: https://rust-lang.github.io/api-guidelines/
- Release-профиль: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
  `panic = "abort"` (уменьшает бинарь и убирает unwind-информацию из артефакта).
- Безопасность-практики Rust: https://rustsec.org/ (здесь актуально:
  отсутствие supply-chain — ноль зависимостей).

## 9. Безопасность (OWASP Top 10 2025 — актуальная редакция на 2026, + ASVS 4.0.3)

Ссылки: https://owasp.org/Top10/ ,
https://owasp.org/www-project-application-security-verification-standard/

| OWASP | Требование в этом проекте |
|---|---|
| A01 Broken Access Control | Привязка к `127.0.0.1` по умолчанию; опциональный allow-list CIDR клиентов; прокси не даёт доступа к портам, отличным от `LCPP_PORT` (SSRF-поверхность = 0, upstream фиксирован конфигом, никогда не из запроса) |
| A02 Cryptographic Failures | Секреты/тела запросов не логируются; TLS — на внешнем edge (документировать); WAL-файлы `0600` |
| A03 Injection | Строгий парсер HTTP (§7): CRLF-injection, smuggling, oversized input — все отклоняются; нет shell/eval/SQL; length-prefixed WAL-парсинг с bounds-проверками |
| A04 Insecure Design | Ограниченная очередь (count + bytes + TTL), backpressure (`503`), rate/DoS limits (§10), fail-open только для метрик, fail-closed для malformed input |
| A05 Security Misconfiguration | Безопасные дефолты (§3), валидация конфига при старте, никаких debug-эндпоинтов, `panic = "abort"` |
| A06 Vulnerable Components | Ноль зависимостей → пустая supply chain; зафиксирован `rust-version` |
| A07 AuthN/AuthZ | Прокси — внутренний компонент; если `PROXY_BIND` ≠ localhost, require `PROXY_ALLOWED_CIDRS` (иначе startup error) |
| A08 Integrity | WAL: CRC-32 + fsync + atomic rename + replay validation (§6); HTTP: пересчёт CL/TE |
| A09 Logging & Monitoring | Структурный audit-лог (timestamp, client, method, path, queue_id, lsn, status, latency); тела не логируются; метрики прокси: очередь depth, wait time, dispatch count, WAL errors |
| A10 SSRF | Upstream host/port из конфига только; `Host` перезаписан; query/path не влияют на destination |

### 10. DoS-защита (детали)

- `MAX_CONCURRENT_CONNECTIONS` — сверх лимита: `503` + `Connection: close`.
- Таймауты: idle (`CLIENT_IDLE_TIMEOUT_SECS`), total (`CLIENT_TOTAL_TIMEOUT_SECS`),
  upstream connect 5 с, upstream read 60 с.
- Чтение тела — ограничено `MAX_BODY_BYTES`, при превышении соединение рвётся с `413`.
- Poller и dispatcher не могут быть заблокированы клиентом (отдельные треды,
  короткие блокировки).

## 11. Структура кода

```
src/
  main.rs        // конфиг, запуск, wiring
  config.rs      // парсинг/валидация конфига
  http.rs        // парсер запросов, форматтер ответов, лимиты
  proxy.rs       // forward/upstream connection, hop-by-hop, streaming
  queue.rs       // RAM-очередь (FIFO, bounds, TTL)
  wal.rs         // WAL: запись, fsync, replay, truncation, rotation
  metrics.rs     // poller llama.cpp /metrics, snapshot
  error.rs       // enum Error + Display/Error
  logging.rs     // минимальный структурный логгер (stdout, ISO-8601)
```

## 12. Тестирование

- **Unit** (без сети): парсер HTTP (векторы smuggling/CRLF/oversize), chunked-декодер,
  CRC-32 (вектор `123456789` → `0xCBF43926`), WAL replay (повреждённый хвост,
  перенос между файлами), очередь (FIFO, лимиты, TTL).
- **Integration**: mock llama.cpp — `std::net::TcpListener` в треде, отдаёт
  `/metrics` (управляемое значение `requests_processing`) и эхо-ответы;
  сценарии: прямой путь, очередь → диспатч после освобождения слота,
  рестарт с WAL-replay, 503 при переполнении, 504 по TTL.
- Критерий: `cargo test` зелёный, `cargo clippy -- -D warnings`, `cargo fmt --check`.

## 13. Definition of Done

1. `cargo build --release` — 0 warnings, бинарь работает без конфига-файла (env only).
2. Все шаги §5 воспроизводятся end-to-end против реального llama.cpp (`--metrics --parallel N`).
3. Kill -9 во время enqueue → рестарт → очередь восстановлена из WAL, ни один
   запрос не потерян и не продублирован.
4. Проверка по чек-листу §9: каждый пункт OWASP имеет реализацию и тест или
   явное обоснование в `SECURITY.md`.

## 14. Источники

- llama.cpp server, `/metrics`: https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md
- Формат Prometheus-метрик llama.cpp (фикс/эволюция): https://github.com/ggml-org/llama.cpp/pull/17386 , https://github.com/ggml-org/llama.cpp/pull/29736
- PostgreSQL WAL: https://www.postgresql.org/docs/current/wal.html
- HTTP/1.1 (RFC 9112): https://www.rfc-editor.org/rfc/rfc9112
- Request smuggling: https://portswigger.net/web-security/request-smuggling
- OWASP Top 10 (2025): https://owasp.org/Top10/
- OWASP ASVS 4.0.3: https://owasp.org/www-project-application-security-verification-standard/
- Rust 2024 edition: https://doc.rust-lang.org/edition-guide/editions/edition2024.html , https://blog.rust-lang.org/2024/10/07/Ed-2024.html
- Rust API Guidelines: https://rust-lang.github.io/api-guidelines/
- Rust security: https://rustsec.org/