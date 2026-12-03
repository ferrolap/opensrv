# Ferrolap fork of opensrv

This repository is a fork of [databendlabs/opensrv](https://github.com/databendlabs/opensrv),
maintained by the Ferrolap project. The original code is Copyright 2021 Datafuse Labs
and is licensed under the Apache License, Version 2.0 (see `LICENSE`). The license and
the original copyright notices are unchanged.

Ferrolap pins this fork by git revision. Branches are based on upstream commit
`de6178b204b3b74ea471426a6fa811835d61b4cd`.

## Changes on `ferrolap/m5-auth` (`opensrv-mysql` only)

Modified files: `mysql/src/lib.rs`, `mysql/src/commands.rs`, `mysql/src/resultset.rs`, `mysql/src/writers.rs`.

1. Authentication failure is reported as `ER_ACCESS_DENIED_ERROR` (1045 / SQLSTATE 28000)
   with the text `Access denied for user '<user>' (using password: YES|NO)`, instead of
   1698. The text does not depend on whether the user exists.
2. Commands the command parser does not recognize (including `COM_CHANGE_USER`,
   `COM_RESET_CONNECTION` and `COM_PROCESS_KILL`) get `ER_UNKNOWN_COM_ERROR`
   (1047 / 08S01) instead of an OK packet.
3. AuthSwitch (Ferrolap architect ruling, 2026-11-27 03:44 EST): whenever the plugin
   named in the client's first packet differs from the expected plugin, the server sends
   AuthSwitchRequest whether or not the first auth response is empty. The first-packet
   data is discarded and only the switched answer is verified. A client without
   `CLIENT_PLUGIN_AUTH` is treated as `mysql_native_password` (no switch). The decision
   depends only on the client's plugin name, not on the user. The request carries the
   shim's `salt()`. (Commit `f42ffc2f` widened the rule differently and was reverted in
   `a48d8682`; this replaces both.)
   Also: when the first packet has `CLIENT_PLUGIN_AUTH` but not
   `CLIENT_SECURE_CONNECTION`, consume the NUL that terminates the auth
   response before parsing the database and plugin fields. Otherwise the
   plugin name is read as empty and a native first packet is wrongly switched.


4. Greeting capabilities (Ferrolap M5 P6 / architect Q5): the server greeting
   also advertises `CLIENT_TRANSACTIONS`, `CLIENT_MULTI_RESULTS`, and
   `CLIENT_MULTI_STATEMENTS`. `CLIENT_DEPRECATE_EOF` stays set; `CLIENT_SSL`
   is still off when TLS is not configured. The default greeting collation is
   45 (utf8mb4_general_ci).
   `QueryResultWriter::client_capabilities()` exposes the flags the client
   declared, so the shim can reject a multi-statement `COM_QUERY` when the
   client did not set `CLIENT_MULTI_STATEMENTS`.
   `QueryResultWriter::error_with` / `RowWriter::finish_error_with` write an
   ERR packet with an explicit errno and SQLSTATE, for mapped codes that are
   not `ErrorKind` variants (for example timeout 3024).
   `QueryResultWriter::flush_pending_more` writes the deferred terminator of the
   previous resultset immediately (with `SERVER_MORE_RESULTS_EXISTS`), so a
   multi-statement batch sees a write failure before running the next statement.
5. **Disconnect detection while a query runs.** `IntermediaryOptions::on_disconnect`
   takes an optional `DisconnectHook` (a generic callback; no dependency on the
   embedding project). When set, the command loop reads ahead on the input
   stream while `on_query` runs and appends the bytes to its own packet buffer
   (no peek, no separate buffer; an append never grows it past 4 KiB). The hook
   fires at most once per query, only on EOF (FIN), a connection reset / abort /
   broken pipe error, or a complete `COM_QUIT` packet at the head of the buffer.
   Any other pipelined bytes, including an incomplete packet, are kept for the
   next command, do not fire the hook, and stop read-ahead for the rest of that
   query. The query future is never dropped by the intermediary; the shim
   decides how to stop. Once the hook has fired, the command loop ends when
   `on_query` returns, without flushing or reading further commands. Write
   failures are returned to the shim as before. With `on_disconnect: None`
   behaviour is unchanged.

6. **Column charset and decimals on the wire.** `Column` now has `charset: u16`
   and `decimals: u8` fields that are written into each COLUMN_DEFINITION41
   packet. A `charset` of `0` selects the default for the column type and
   flags: `utf8mb4_general_ci` (45) for character types (`STRING`,
   `VAR_STRING`, `VARCHAR`, `ENUM`, `SET`, `JSON`) that are not flagged
   binary or blob, and `binary` (63) otherwise. A non-zero `charset` is
   written as-is. `decimals` is written as given (default `0`); callers
   should set `31` for `FLOAT`/`DOUBLE`, the type's scale for `DECIMAL`,
   and `6` for `DATETIME`.

Tests for these changes: `mysql/tests/it/ferrolap.rs`
(`cargo test -p opensrv-mysql --test it ferrolap`). Unit tests in
`mysql/src/writers.rs` also parse COLUMN_DEFINITION41 packets and assert
charset and decimals.

## COM_FIELD_LIST dispatch

`opensrv-mysql` dispatches `COM_FIELD_LIST` to `AsyncMysqlShim::on_list_fields`
with the UTF-8 table name and wildcard as sent by the client. The table name
must end with a NUL separator, and the wildcard may be empty. The shim handles
any filtering. If the separator is missing or either field contains invalid
UTF-8, the server replies with `ER_UNKNOWN_COM_ERROR` (1047 / 08S01), skips
the hook, and keeps the connection open.

`ListFieldsWriter::finish` sends the supplied column definitions with
`COM_FIELD_LIST` default-value markers and ends the response with an EOF
packet or a `0xfe` OK packet according to `CLIENT_DEPRECATE_EOF`.
`ListFieldsWriter::error` sends a MySQL ERR packet. An override must call
one of these methods to send a response. The default hook
preserves the previous empty `0xfe` OK response for all capability settings.

## Packet framing and command dispatch

- After a `0xFFFFFF`-byte chunk, `PacketReader` waits for a short or empty
  continuation packet to complete the logical message and returns that
  final packet's sequence ID. A continuation with an unexpected sequence ID
  causes a framing error and closes the connection.
- Sequence IDs wrap from 255 to 0 when assembling an incoming multi-packet
  message and when setting the first response sequence ID, including for
  handshake and authentication responses.
- `PacketWriter` ends every logical message whose payload is a positive
  multiple of 16,777,215 bytes with a zero-length continuation packet.
  The continuation uses the next sequence ID.
- `COM_STMT_SEND_LONG_DATA` returns `ER_UNKNOWN_COM_ERROR`
  (1047 / 08S01, `Unknown command`) for any statement ID and stores no data.
  The connection remains open and accepts a subsequent `COM_PING`.
- `COM_STMT_EXECUTE` with an unknown statement ID returns the same 1047 error
  and keeps the connection open. The Ferrolap design already specifies 1047
  for unknown IDs on both commands rather than MySQL's
  `ER_UNKNOWN_STMT_HANDLER` (1243).
- `COM_PROCESS_INFO` dispatches to `AsyncMysqlShim::on_process_info` with a
  `QueryResultWriter` for a text result set shaped like `SHOW PROCESSLIST`
  without `FULL`. `COM_PROCESS_KILL` dispatches to
  `AsyncMysqlShim::on_process_kill` with a four-byte little-endian thread ID
  and a `ProcessKillWriter` for an OK or ERR packet, such as
  `ER_NO_SUCH_THREAD` (1094 / HY000, `Unknown thread id: <id>`).
  Overrides must send a response. The default hooks return 1047 and keep the
  connection open. `COM_PROCESS_INFO` with trailing bytes after the command
  byte returns 1047, skips the hook, and keeps the connection open.
  A kill payload whose length differs from four bytes
  returns 1047, skips the hook, and keeps the connection open.

## Connection status on the wire

- MySQL greetings, authentication OK packets, and subsequent OK and EOF
  responses now advertise `SERVER_STATUS_AUTOCOMMIT` by default. Shims can
  override the baseline with `AsyncMysqlShim::server_status`. The baseline
  is added to each response's flags. `SERVER_MORE_RESULTS_EXISTS` and
  `SERVER_SESSION_STATE_CHANGED` are set per response.
