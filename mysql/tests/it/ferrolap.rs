// Copyright 2026 the Ferrolap authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Tests for the Ferrolap fork changes described in FERROLAP_FORK.md.

use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use opensrv_mysql::{
    AsyncMysqlIntermediary, AsyncMysqlShim, CapabilityFlags, Column, ColumnType, DisconnectHook,
    ErrorKind, InitWriter, IntermediaryOptions, ListFieldsWriter, ParamParser, ProcessKillWriter,
    QueryResultWriter, ServerHandshakeConfig, StatementMetaWriter, StatusFlags, U24_MAX,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, WriteHalf};
use tokio::net::{TcpListener, TcpStream};

const CLIENT_PROTOCOL_41: u32 = 1 << 9;
const CLIENT_SECURE_CONNECTION: u32 = 1 << 15;
const CLIENT_PLUGIN_AUTH: u32 = 1 << 19;
const CLIENT_SSL: u32 = 1 << 11;
const CLIENT_TRANSACTIONS: u32 = 1 << 13;
const CLIENT_MULTI_STATEMENTS: u32 = 1 << 16;
const CLIENT_MULTI_RESULTS: u32 = 1 << 17;
const CLIENT_SESSION_TRACK: u32 = 1 << 23;
const CLIENT_DEPRECATE_EOF: u32 = 1 << 24;

/// Per-connection salt the shim hands out; differs from upstream's fixed salt.
const SHIM_SALT: [u8; 20] = *b"ferrolap-test-salt-1";
const UPSTREAM_FIXED_SALT: &[u8; 20] = b";X,po_k}>o6^Wz!/kM}N";

/// Recorded `(auth_plugin, auth_data)` pairs.
type Calls = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Accepts exactly the auth response `[0x42; 20]` and records every call.
struct Shim {
    calls: Calls,
}

#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for Shim {
    type Error = io::Error;

    fn salt(&self) -> [u8; 20] {
        SHIM_SALT
    }

    async fn authenticate(
        &self,
        auth_plugin: &str,
        _username: &[u8],
        _salt: &[u8],
        auth_data: &[u8],
    ) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push((auth_plugin.to_owned(), auth_data.to_vec()));
        auth_data == [0x42; 20]
    }

    async fn on_prepare<'a>(
        &'a mut self,
        _query: &'a str,
        info: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        info.reply(1, &[], &[]).await
    }

    async fn on_execute<'a>(
        &'a mut self,
        _id: u32,
        _params: ParamParser<'a>,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        results.completed(Default::default()).await
    }

    async fn on_close<'a>(&'a mut self, _stmt: u32)
    where
        W: 'async_trait,
    {
    }

    async fn on_query<'a>(
        &'a mut self,
        _query: &'a str,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        results.completed(Default::default()).await
    }

    async fn on_init<'a>(
        &'a mut self,
        _schema: &'a str,
        writer: InitWriter<'a, W>,
    ) -> io::Result<()> {
        writer.ok().await
    }
}

async fn start() -> (u16, Calls) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let shim_calls = Arc::clone(&calls);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, write) = stream.into_split();
        let _ = AsyncMysqlIntermediary::run_on(Shim { calls: shim_calls }, read, write).await;
    });
    (port, calls)
}

async fn read_packet(stream: &mut (impl AsyncRead + Unpin)) -> (u8, Vec<u8>) {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    let len = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    (header[3], payload)
}

async fn write_packet(stream: &mut (impl AsyncWrite + Unpin), seq: u8, payload: &[u8]) {
    let mut header = (payload.len() as u32).to_le_bytes();
    header[3] = seq;
    stream.write_all(&header).await.unwrap();
    stream.write_all(payload).await.unwrap();
}

fn handshake_response(plugin: &str, auth: &[u8]) -> Vec<u8> {
    handshake_response_with(
        CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH,
        "u",
        plugin,
        auth,
    )
}

fn handshake_response_with(capabilities: u32, user: &str, plugin: &str, auth: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&capabilities.to_le_bytes());
    body.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    body.push(33);
    body.extend_from_slice(&[0u8; 23]);
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    if capabilities & CLIENT_SECURE_CONNECTION != 0 {
        body.push(auth.len() as u8);
        body.extend_from_slice(auth);
    } else {
        body.extend_from_slice(auth);
        body.push(0);
    }
    if capabilities & CLIENT_PLUGIN_AUTH != 0 {
        body.extend_from_slice(plugin.as_bytes());
        body.push(0);
    }
    body
}

/// Send `first`, expect an AuthSwitchRequest carrying the shim's salt, answer
/// with `switched`, and return the server's final packet.
async fn switch_and_answer(port: u16, first: Vec<u8>, switched: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    write_packet(&mut stream, 1, &first).await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    assert_eq!(
        payload[0], 0xfe,
        "expected AuthSwitchRequest, got {payload:?}"
    );
    let name = b"mysql_native_password\0";
    assert!(payload[1..].starts_with(name));
    let salt = &payload[1 + name.len()..1 + name.len() + 20];
    assert_eq!(
        salt,
        SHIM_SALT.as_slice(),
        "AuthSwitchRequest must carry salt()"
    );
    assert_ne!(salt, UPSTREAM_FIXED_SALT.as_slice());
    write_packet(&mut stream, 3, switched).await;
    let (seq, answer) = read_packet(&mut stream).await;
    assert_eq!(seq, 4);
    answer
}

fn errno(payload: &[u8]) -> (u16, String) {
    assert_eq!(payload[0], 0xff, "expected ERR, got {payload:?}");
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    assert_eq!(payload[3], b'#');
    (code, String::from_utf8(payload[4..9].to_vec()).unwrap())
}

/// Log in with a native response; returns the stream positioned after OK.
async fn login(port: u16, auth: &[u8]) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    write_packet(
        &mut stream,
        1,
        &handshake_response("mysql_native_password", auth),
    )
    .await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    (stream, payload)
}

#[tokio::test]
async fn failed_authentication_is_1045_access_denied() {
    let (port, _) = start().await;
    let (_stream, payload) = login(port, &[0x11; 20]).await;
    let (code, state) = errno(&payload);
    assert_eq!(code, 1045);
    assert_eq!(state, "28000");
    let message = String::from_utf8_lossy(&payload[9..]).to_string();
    assert_eq!(message, "Access denied for user 'u' (using password: YES)");
}

#[tokio::test]
async fn auth_switch_still_follows_the_upstream_rule() {
    let (port, calls) = start().await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    // Another plugin with an empty first response: upstream switches.
    write_packet(
        &mut stream,
        1,
        &handshake_response("caching_sha2_password", &[]),
    )
    .await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    assert_eq!(payload[0], 0xfe, "expected AuthSwitchRequest");
    assert!(payload[1..].starts_with(b"mysql_native_password\0"));
    write_packet(&mut stream, 3, &[0x42; 20]).await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 4);
    assert_eq!(payload[0], 0x00, "expected OK, got {payload:?}");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "mysql_native_password");
    assert_eq!(calls[0].1, vec![0x42; 20]);
}

#[tokio::test]
async fn unrecognized_commands_are_1047_not_ok() {
    let (mut stream, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    // COM_CHANGE_USER, COM_RESET_CONNECTION, then an unknown byte.
    for command in [b"\x11r\0".as_slice(), b"\x1f", b"\xee"] {
        assert_unknown_command_then_ping(&mut stream, command).await;
    }
    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn non_empty_answer_for_another_plugin_is_switched_and_discarded() {
    for user in ["u", "unknown-user"] {
        let (port, calls) = start().await;
        // A MySQL 8.x style first packet: caching_sha2_password with 32 bytes.
        // The [0x42; 20] prefix would pass if it were not discarded.
        let mut first_data = vec![0x42; 20];
        first_data.extend_from_slice(&[0x99; 12]);
        let first = handshake_response_with(
            CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH,
            user,
            "caching_sha2_password",
            &first_data,
        );
        let answer = switch_and_answer(port, first, &[0x42; 20]).await;
        assert_eq!(answer[0], 0x00, "{user}: expected OK, got {answer:?}");
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "only the switched answer is verified");
        assert_eq!(
            calls[0],
            ("mysql_native_password".to_owned(), vec![0x42; 20])
        );
    }
}

#[tokio::test]
async fn first_packet_data_alone_never_logs_in_after_a_switch() {
    let (port, calls) = start().await;
    let first = handshake_response("caching_sha2_password", &[0x42; 20]);
    let answer = switch_and_answer(port, first, &[0x11; 20]).await;
    assert_eq!(answer[0], 0xff);
    assert_eq!(u16::from_le_bytes([answer[1], answer[2]]), 1045);
    assert_eq!(calls.lock().unwrap()[0].1, vec![0x11; 20]);
}

#[tokio::test]
async fn native_plugin_and_no_plugin_auth_are_verified_without_switch() {
    // Same plugin name: verified directly.
    let (port, calls) = start().await;
    let (_stream, payload) = login(port, &[0x42; 20]).await;
    assert_eq!(payload[0], 0x00);
    assert_eq!(calls.lock().unwrap().len(), 1);

    // No CLIENT_PLUGIN_AUTH: treated as mysql_native_password, no switch.
    let (port, calls) = start().await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    let first = handshake_response_with(
        CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION,
        "u",
        "",
        &[0x42; 20],
    );
    write_packet(&mut stream, 1, &first).await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    assert_eq!(
        payload[0], 0x00,
        "expected OK without a switch, got {payload:?}"
    );
    assert_eq!(calls.lock().unwrap()[0].1, vec![0x42; 20]);
}

#[tokio::test]
async fn nul_terminated_native_first_packet_is_not_switched() {
    let (port, calls) = start().await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    // PROTOCOL_41 + PLUGIN_AUTH, no SECURE_CONNECTION: auth data is NUL-terminated.
    let first = handshake_response_with(
        CLIENT_PROTOCOL_41 | CLIENT_PLUGIN_AUTH,
        "u",
        "mysql_native_password",
        &[0x42; 20],
    );
    write_packet(&mut stream, 1, &first).await;
    let (seq, payload) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    assert_eq!(
        payload[0], 0x00,
        "same plugin must be verified without AuthSwitch, got {payload:?}"
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "mysql_native_password");
    assert_eq!(calls[0].1, vec![0x42; 20]);
}

#[tokio::test]
async fn nul_terminated_other_plugin_is_still_switched() {
    let (port, calls) = start().await;
    let first = handshake_response_with(
        CLIENT_PROTOCOL_41 | CLIENT_PLUGIN_AUTH,
        "u",
        "caching_sha2_password",
        &[0x99; 20],
    );
    let answer = switch_and_answer(port, first, &[0x42; 20]).await;
    assert_eq!(answer[0], 0x00, "expected OK after switch, got {answer:?}");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, vec![0x42; 20]);
}

fn greeting_capabilities(payload: &[u8]) -> u32 {
    assert_eq!(payload[0], 10, "protocol version");
    let version_end = payload[1..].iter().position(|&b| b == 0).expect("version");
    // after version NUL: connection id (4), scramble #1 (8), filler (1),
    // cap low (2), charset (1), status (2), cap high (2)
    let i = 1 + version_end + 1 + 4 + 8 + 1;
    let cap_low = u16::from_le_bytes([payload[i], payload[i + 1]]);
    let cap_high = u16::from_le_bytes([payload[i + 5], payload[i + 6]]);
    u32::from(cap_low) | (u32::from(cap_high) << 16)
}

#[tokio::test]
async fn greeting_advertises_transaction_and_multi_statement_capabilities() {
    let (port, _calls) = start().await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (_seq, payload) = read_packet(&mut stream).await;
    let caps = greeting_capabilities(&payload);
    let version_end = payload[1..].iter().position(|&b| b == 0).expect("version");
    // after version NUL: connection id (4), scramble #1 (8), filler (1), cap low (2), charset
    let charset_at = 1 + version_end + 1 + 4 + 8 + 1 + 2;
    assert_eq!(payload[charset_at], 45);
    assert_ne!(caps & CLIENT_TRANSACTIONS, 0);
    assert_ne!(caps & CLIENT_MULTI_RESULTS, 0);
    assert_ne!(caps & CLIENT_MULTI_STATEMENTS, 0);
    assert_ne!(caps & CLIENT_DEPRECATE_EOF, 0);
    assert_eq!(caps & CLIENT_SSL, 0);
}

type FieldListCalls = Arc<Mutex<Vec<(String, String)>>>;

struct QueryShim {
    server_status: StatusFlags,
    caps: Arc<Mutex<Option<CapabilityFlags>>>,
    field_list_calls: FieldListCalls,
}

#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for QueryShim {
    type Error = io::Error;

    fn server_status(&self) -> StatusFlags {
        self.server_status
    }

    fn salt(&self) -> [u8; 20] {
        SHIM_SALT
    }

    async fn authenticate(
        &self,
        _auth_plugin: &str,
        _username: &[u8],
        _salt: &[u8],
        auth_data: &[u8],
    ) -> bool {
        auth_data == [0x42; 20]
    }

    async fn on_prepare<'a>(
        &'a mut self,
        _query: &'a str,
        info: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        info.reply(1, &[], &[]).await
    }

    async fn on_execute<'a>(
        &'a mut self,
        _id: u32,
        _params: ParamParser<'a>,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        results.completed(Default::default()).await
    }

    async fn on_close<'a>(&'a mut self, _stmt: u32)
    where
        W: 'async_trait,
    {
    }

    async fn on_query<'a>(
        &'a mut self,
        _query: &'a str,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        *self.caps.lock().unwrap() = Some(results.client_capabilities());
        results.completed(Default::default()).await
    }

    async fn on_init<'a>(
        &'a mut self,
        _schema: &'a str,
        writer: InitWriter<'a, W>,
    ) -> io::Result<()> {
        writer.ok().await
    }

    async fn on_list_fields<'a>(
        &'a mut self,
        table: &'a str,
        wildcard: &'a str,
        writer: ListFieldsWriter<'a, W>,
    ) -> io::Result<()> {
        self.field_list_calls
            .lock()
            .unwrap()
            .push((table.to_owned(), wildcard.to_owned()));
        match table {
            "empty" => writer.finish(&[]).await,
            "missing" => {
                writer
                    .error(ErrorKind::ER_NO_SUCH_TABLE, b"missing table")
                    .await
            }
            _ => {
                let columns = [
                    Column {
                        table: table.to_owned(),
                        column: "name".to_owned(),
                        coltype: ColumnType::MYSQL_TYPE_VAR_STRING,
                        charset: 255,
                        ..Default::default()
                    },
                    Column {
                        table: table.to_owned(),
                        column: "price".to_owned(),
                        coltype: ColumnType::MYSQL_TYPE_NEWDECIMAL,
                        decimals: 2,
                        ..Default::default()
                    },
                ];
                writer.finish(&columns).await
            }
        }
    }

    async fn on_process_info<'a>(
        &'a mut self,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        let columns = [Column {
            column: "Id".to_owned(),
            coltype: ColumnType::MYSQL_TYPE_LONG,
            ..Default::default()
        }];
        let mut rows = results.start(&columns).await?;
        rows.write_row([0x01020304u32]).await?;
        rows.finish().await
    }

    async fn on_process_kill<'a>(
        &'a mut self,
        id: u32,
        writer: ProcessKillWriter<'a, W>,
    ) -> io::Result<()> {
        if id == 0x01020304 {
            writer.ok().await
        } else {
            let message = format!("Unknown thread id: {id}");
            writer
                .error(ErrorKind::ER_NO_SUCH_THREAD, message.as_bytes())
                .await
        }
    }
}

async fn start_query_shim() -> (u16, Arc<Mutex<Option<CapabilityFlags>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let caps = Arc::new(Mutex::new(None));
    let shim_caps = Arc::clone(&caps);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, write) = stream.into_split();
        let _ = AsyncMysqlIntermediary::run_on(
            QueryShim {
                server_status: StatusFlags::SERVER_STATUS_AUTOCOMMIT,
                caps: shim_caps,
                field_list_calls: Arc::default(),
            },
            read,
            write,
        )
        .await;
    });
    (port, caps)
}

async fn query_after_login(port: u16, handshake_caps: u32) -> (u8, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    let first = handshake_response_with(handshake_caps, "u", "mysql_native_password", &[0x42; 20]);
    write_packet(&mut stream, 1, &first).await;
    let (_seq, payload) = read_packet(&mut stream).await;
    assert_eq!(payload[0], 0x00, "expected OK, got {payload:?}");
    let mut body = vec![0x03]; // COM_QUERY
    body.extend_from_slice(b"SELECT 1");
    write_packet(&mut stream, 0, &body).await;
    read_packet(&mut stream).await
}

#[tokio::test]
async fn query_result_writer_exposes_client_capabilities() {
    let base = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;

    let (port, caps) = start_query_shim().await;
    let _ = query_after_login(port, base).await;
    let seen = caps.lock().unwrap().expect("on_query should run");
    assert!(
        !seen.contains(CapabilityFlags::CLIENT_MULTI_STATEMENTS),
        "client did not declare MULTI_STATEMENTS: {seen:?}"
    );

    let (port, caps) = start_query_shim().await;
    let _ = query_after_login(port, base | CLIENT_MULTI_STATEMENTS).await;
    let seen = caps.lock().unwrap().expect("on_query should run");
    assert!(
        seen.contains(CapabilityFlags::CLIENT_MULTI_STATEMENTS),
        "client declared MULTI_STATEMENTS: {seen:?}"
    );
}

const COMMAND_TEST_BASE_CAPS: u32 =
    CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
const FIELD_LIST_EOF: &[u8] = &[0xfe, 0, 0, 2, 0];
const FIELD_LIST_OK: &[u8] = &[0xfe, 0, 0, 2, 0, 0, 0];

async fn connect_duplex_client<B>(
    shim: B,
    capabilities: u32,
) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>)
where
    B: AsyncMysqlShim<WriteHalf<DuplexStream>, Error = io::Error> + Send + Sync + 'static,
{
    connect_duplex_client_with_status(shim, capabilities, 0x0002).await
}

async fn connect_duplex_client_with_status<B>(
    shim: B,
    capabilities: u32,
    expected_status: u16,
) -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>)
where
    B: AsyncMysqlShim<WriteHalf<DuplexStream>, Error = io::Error> + Send + Sync + 'static,
{
    let (mut client, server) = tokio::io::duplex(4096);
    let (read, write) = tokio::io::split(server);
    let server = tokio::spawn(AsyncMysqlIntermediary::run_on(shim, read, write));
    let (_, greeting) = read_packet(&mut client).await;
    assert_greeting_status(&greeting, expected_status);
    let first = handshake_response_with(
        COMMAND_TEST_BASE_CAPS | capabilities,
        "u",
        "mysql_native_password",
        &[0x42; 20],
    );
    write_packet(&mut client, 1, &first).await;
    let (seq, payload) = read_packet(&mut client).await;
    assert_eq!(seq, 2);
    assert_eq!(payload[0], 0x00, "expected OK, got {payload:?}");
    assert_eq!(&payload[3..5], &expected_status.to_le_bytes());
    (client, server)
}

fn assert_greeting_status(greeting: &[u8], expected_status: u16) {
    let version_end = greeting[1..].iter().position(|&b| b == 0).expect("version") + 1;
    let status_at = version_end + 1 + 4 + 8 + 1 + 2 + 1;
    assert_eq!(
        &greeting[status_at..status_at + 2],
        &expected_status.to_le_bytes()
    );
}

#[tokio::test]
async fn explicit_greeting_status_keeps_upper_byte_and_filters_packet_flags() {
    let config = ServerHandshakeConfig {
        version: "5.7.0-test".to_owned(),
        connection_id: 1,
        default_auth_plugin: "mysql_native_password".to_owned(),
        scramble: SHIM_SALT,
    };
    let status = StatusFlags::SERVER_STATUS_DB_DROPPED
        | StatusFlags::SERVER_MORE_RESULTS_EXISTS
        | StatusFlags::SERVER_SESSION_STATE_CHANGED;
    let (mut client, server) = tokio::io::duplex(4096);
    let (read, mut write) = tokio::io::split(server);
    let client_handshake = async {
        let (seq, greeting) = read_packet(&mut client).await;
        assert_eq!(seq, 0);
        assert_greeting_status(&greeting, 0x0100);
        let first = handshake_response_with(
            COMMAND_TEST_BASE_CAPS,
            "u",
            "mysql_native_password",
            &[0x42; 20],
        );
        write_packet(&mut client, 1, &first).await;
    };
    let (handshake, ()) = tokio::join!(
        AsyncMysqlIntermediary::<QueryShim, _, _>::init_before_ssl_with_config_and_status(
            &config,
            status,
            read,
            &mut write,
            #[cfg(feature = "tls")]
            &None,
        ),
        client_handshake,
    );
    assert!(!handshake.unwrap().0);
}

#[tokio::test]
async fn default_server_status_is_advertised_in_greeting_auth_and_query_ok() {
    let (mut client, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    write_packet(&mut client, 0, b"\x03DO 1").await;
    assert_eq!(
        read_packet(&mut client).await,
        (1, vec![0, 0, 0, 2, 0, 0, 0])
    );
    write_packet(&mut client, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn server_status_is_used_in_ok_and_eof_result_set_terminators() {
    for (status, expected) in [
        (StatusFlags::SERVER_STATUS_AUTOCOMMIT, 2),
        (StatusFlags::empty(), 0),
        (StatusFlags::SERVER_STATUS_DB_DROPPED, 0x0100),
        (
            StatusFlags::SERVER_STATUS_AUTOCOMMIT
                | StatusFlags::SERVER_MORE_RESULTS_EXISTS
                | StatusFlags::SERVER_SESSION_STATE_CHANGED,
            2,
        ),
    ] {
        for capabilities in [0, CLIENT_DEPRECATE_EOF] {
            let shim = QueryShim {
                server_status: status,
                caps: Arc::default(),
                field_list_calls: Arc::default(),
            };
            let (mut client, server) =
                connect_duplex_client_with_status(shim, capabilities, expected).await;
            let [status_lo, status_hi] = expected.to_le_bytes();
            for command in [b"\x03DO 1".as_slice(), b"\x0e"] {
                write_packet(&mut client, 0, command).await;
                assert_eq!(
                    read_packet(&mut client).await,
                    (1, vec![0, 0, 0, status_lo, status_hi, 0, 0])
                );
            }

            write_packet(&mut client, 0, b"\x0a").await;
            assert_eq!(read_packet(&mut client).await, (1, vec![1]));
            let (seq, _) = read_packet(&mut client).await;
            assert_eq!(seq, 2);
            if capabilities == 0 {
                assert_eq!(
                    read_packet(&mut client).await,
                    (3, vec![0xfe, 0, 0, status_lo, status_hi])
                );
                assert_eq!(read_packet(&mut client).await.0, 4);
                assert_eq!(
                    read_packet(&mut client).await,
                    (5, vec![0xfe, 0, 0, status_lo, status_hi])
                );
            } else {
                assert_eq!(read_packet(&mut client).await.0, 3);
                assert_eq!(
                    read_packet(&mut client).await,
                    (4, vec![0xfe, 0, 0, status_lo, status_hi, 0, 0])
                );
            }
            write_packet(&mut client, 0, b"\x01").await;
            server.await.unwrap().unwrap();
        }
    }
}

fn assert_field_list_column(
    mut payload: &[u8],
    table: &[u8],
    name: &[u8],
    charset: u16,
    decimals: u8,
) {
    for expected in [b"def".as_slice(), b"", table, b"", name, b""] {
        let (len, rest) = payload.split_first().unwrap();
        let (value, rest) = rest.split_at(usize::from(*len));
        assert_eq!(value, expected);
        payload = rest;
    }
    assert_eq!(payload.len(), 14);
    assert_eq!(payload[0], 0x0c);
    assert_eq!(u16::from_le_bytes([payload[1], payload[2]]), charset);
    assert_eq!(payload[10], decimals);
    assert_eq!(payload[13], 0xfb);
}

#[tokio::test]
async fn field_list_sends_columns_and_negotiated_terminator() {
    for (cap, terminator) in [(0, FIELD_LIST_EOF), (CLIENT_DEPRECATE_EOF, FIELD_LIST_OK)] {
        let calls = FieldListCalls::default();
        let (mut stream, server) = connect_duplex_client(
            QueryShim {
                server_status: StatusFlags::SERVER_STATUS_AUTOCOMMIT,
                caps: Arc::default(),
                field_list_calls: Arc::clone(&calls),
            },
            cap,
        )
        .await;

        write_packet(&mut stream, 0, b"\x04widgets\0na%").await;
        let (seq, name) = read_packet(&mut stream).await;
        assert_eq!(seq, 1);
        assert_field_list_column(&name, b"widgets", b"name", 255, 0);
        let (seq, price) = read_packet(&mut stream).await;
        assert_eq!(seq, 2);
        assert_field_list_column(&price, b"widgets", b"price", 63, 2);
        let (seq, end) = read_packet(&mut stream).await;
        assert_eq!((seq, end.as_slice()), (3, terminator));

        write_packet(&mut stream, 0, b"\x04empty\0").await;
        let (seq, end) = read_packet(&mut stream).await;
        assert_eq!((seq, end.as_slice()), (1, terminator));

        write_packet(&mut stream, 0, b"\x04missing\0").await;
        let (seq, err) = read_packet(&mut stream).await;
        assert_eq!(seq, 1);
        assert_eq!(err, b"\xff\x7a\x04#42S02missing table");

        write_packet(&mut stream, 0, b"\x01").await;
        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
        server.await.unwrap().unwrap();
        assert_eq!(
            calls
                .lock()
                .unwrap()
                .iter()
                .map(|(table, wildcard)| (table.as_str(), wildcard.as_str()))
                .collect::<Vec<_>>(),
            [("widgets", "na%"), ("empty", ""), ("missing", "")]
        );
    }
}

#[tokio::test]
async fn field_list_default_hook_preserves_legacy_reply() {
    for cap in [
        0,
        CLIENT_DEPRECATE_EOF,
        CLIENT_SESSION_TRACK,
        CLIENT_DEPRECATE_EOF | CLIENT_SESSION_TRACK,
    ] {
        let (mut stream, server) = connect_duplex_client(
            Shim {
                calls: Arc::default(),
            },
            cap,
        )
        .await;
        stream
            .write_all(&frame(0, b"\x04widgets\0na%"))
            .await
            .unwrap();
        stream.write_all(&frame(0, b"\x01")).await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        let mut expected = FIELD_LIST_OK.to_vec();
        if cap & CLIENT_SESSION_TRACK != 0 {
            expected.push(0); // Length of the empty info string.
        }
        assert_eq!(reply, frame(1, &expected));
        server.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn field_list_rejects_invalid_utf8() {
    for payload in [b"\x04\xff\0%".as_slice(), b"\x04widgets\0\xff"] {
        assert_field_list_rejected(payload).await;
    }
}

#[tokio::test]
async fn field_list_rejects_missing_table_terminator() {
    for payload in [b"\x04".as_slice(), b"\x04widgets"] {
        assert_field_list_rejected(payload).await;
    }
}

async fn assert_field_list_rejected(payload: &[u8]) {
    let calls = FieldListCalls::default();
    let (mut stream, server) = connect_duplex_client(
        QueryShim {
            server_status: StatusFlags::SERVER_STATUS_AUTOCOMMIT,
            caps: Arc::default(),
            field_list_calls: Arc::clone(&calls),
        },
        0,
    )
    .await;

    assert_unknown_command_then_ping(&mut stream, payload).await;
    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
    assert!(calls.lock().unwrap().is_empty());
}

async fn assert_unknown_command_then_ping(stream: &mut DuplexStream, command: &[u8]) {
    write_packet(stream, 0, command).await;
    assert_error_then_ping(stream, 1).await;
}

async fn assert_error_then_ping(stream: &mut DuplexStream, error_seq: u8) {
    write_packet(stream, 0, b"\x0e").await;
    let (seq, err) = read_packet(stream).await;
    assert_eq!(
        (seq, err.as_slice()),
        (error_seq, b"\xff\x17\x04#08S01Unknown command".as_slice())
    );
    let (seq, ok) = read_packet(stream).await;
    assert_eq!((seq, ok.as_slice()), (1, &[0, 0, 0, 2, 0, 0, 0][..]));
}

#[tokio::test]
async fn unknown_statement_commands_return_1047_and_keep_connection_open() {
    let (mut stream, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    // COM_STMT_EXECUTE for statement 2, with flags 0 and iteration count 1.
    assert_unknown_command_then_ping(&mut stream, b"\x17\x02\0\0\0\0\x01\0\0\0").await;
    // COM_STMT_SEND_LONG_DATA for statement 2, parameter 0.
    assert_unknown_command_then_ping(&mut stream, b"\x18\x02\0\0\0\0\0value").await;
    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn long_data_for_known_statement_returns_1047_and_keeps_connection_open() {
    let (mut stream, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    write_packet(&mut stream, 0, b"\x16SELECT 1").await;
    let (seq, prepared) = read_packet(&mut stream).await;
    assert_eq!(seq, 1);
    assert_eq!(&prepared[..5], b"\0\x01\0\0\0");

    assert_unknown_command_then_ping(&mut stream, b"\x18\x01\0\0\0\0\0value").await;
    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn full_long_data_waits_for_empty_continuation() {
    let (mut stream, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    let mut payload = vec![0; U24_MAX];
    payload[..7].copy_from_slice(b"\x18\x01\0\0\0\0\0");
    write_packet(&mut stream, 254, &payload).await;

    // Give the server a chance to consume the full chunk before sending its terminator.
    let early_reply =
        tokio::time::timeout(std::time::Duration::from_millis(50), stream.read_u8()).await;
    assert!(
        early_reply.is_err(),
        "unexpected early reply: {early_reply:?}"
    );

    write_packet(&mut stream, 255, b"").await;
    assert_error_then_ping(&mut stream, 0).await;
    write_packet(&mut stream, 0, b"\x01").await;
    let mut remaining = Vec::new();
    stream.read_to_end(&mut remaining).await.unwrap();
    assert!(remaining.is_empty());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn default_process_hooks_return_1047_and_keep_connection_open() {
    let (mut stream, server) = connect_duplex_client(
        Shim {
            calls: Arc::default(),
        },
        0,
    )
    .await;
    assert_unknown_command_then_ping(&mut stream, b"\x0a").await;
    assert_unknown_command_then_ping(&mut stream, b"\x0c\x04\x03\x02\x01").await;
    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn process_hooks_dispatch_and_send_responses() {
    let (mut stream, server) = connect_duplex_client(
        QueryShim {
            server_status: StatusFlags::SERVER_STATUS_AUTOCOMMIT,
            caps: Arc::default(),
            field_list_calls: Arc::default(),
        },
        0,
    )
    .await;

    write_packet(&mut stream, 0, b"\x0a").await;
    assert_eq!(read_packet(&mut stream).await, (1, vec![1]));
    let (seq, column) = read_packet(&mut stream).await;
    assert_eq!(seq, 2);
    let mut metadata = column.as_slice();
    for expected in [b"def".as_slice(), b"", b"", b"", b"Id", b""] {
        let (len, rest) = metadata.split_first().unwrap();
        let (value, rest) = rest.split_at(usize::from(*len));
        assert_eq!(value, expected);
        metadata = rest;
    }
    assert_eq!(metadata.len(), 13);
    assert_eq!(metadata[7], ColumnType::MYSQL_TYPE_LONG as u8);
    assert_eq!(read_packet(&mut stream).await, (3, FIELD_LIST_EOF.to_vec()));
    assert_eq!(
        read_packet(&mut stream).await,
        (4, b"\x0816909060".to_vec())
    );
    assert_eq!(read_packet(&mut stream).await, (5, FIELD_LIST_EOF.to_vec()));

    write_packet(&mut stream, 0, b"\x0c\x04\x03\x02\x01").await;
    assert_eq!(
        read_packet(&mut stream).await,
        (1, vec![0, 0, 0, 2, 0, 0, 0])
    );
    write_packet(&mut stream, 0, b"\x0c\x07\0\0\0").await;
    assert_eq!(
        read_packet(&mut stream).await,
        (1, b"\xff\x46\x04#HY000Unknown thread id: 7".to_vec())
    );

    assert_unknown_command_then_ping(&mut stream, b"\x0a\0").await;
    write_packet(&mut stream, 255, b"\x0c").await;
    assert_error_then_ping(&mut stream, 0).await;

    for malformed in [
        b"\x0c".as_slice(),
        b"\x0c\x04\x03\x02",
        b"\x0c\x04\x03\x02\x01\0",
    ] {
        assert_unknown_command_then_ping(&mut stream, malformed).await;
    }

    write_packet(&mut stream, 0, b"\x01").await;
    server.await.unwrap().unwrap();
}

/// Writes one OK, flushes it with `flush_pending_more`, then waits for the test
/// before completing a second OK.
struct FlushShim {
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for FlushShim {
    type Error = io::Error;

    fn salt(&self) -> [u8; 20] {
        SHIM_SALT
    }

    async fn authenticate(
        &self,
        _auth_plugin: &str,
        _username: &[u8],
        _salt: &[u8],
        auth_data: &[u8],
    ) -> bool {
        auth_data == [0x42; 20]
    }

    async fn on_prepare<'a>(
        &'a mut self,
        _query: &'a str,
        info: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        info.reply(1, &[], &[]).await
    }

    async fn on_execute<'a>(
        &'a mut self,
        _id: u32,
        _params: ParamParser<'a>,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        results.completed(Default::default()).await
    }

    async fn on_close<'a>(&'a mut self, _stmt: u32)
    where
        W: 'async_trait,
    {
    }

    async fn on_query<'a>(
        &'a mut self,
        _query: &'a str,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        let mut results = results
            .complete_one(opensrv_mysql::OkResponse {
                affected_rows: 1,
                ..Default::default()
            })
            .await?;
        results.flush_pending_more().await?;
        self.release.notified().await;
        results
            .completed(opensrv_mysql::OkResponse {
                affected_rows: 2,
                ..Default::default()
            })
            .await
    }

    async fn on_init<'a>(
        &'a mut self,
        _schema: &'a str,
        writer: InitWriter<'a, W>,
    ) -> io::Result<()> {
        writer.ok().await
    }
}

#[tokio::test]
async fn flush_pending_more_sends_the_previous_terminator_immediately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let release = Arc::new(tokio::sync::Notify::new());
    let shim_release = Arc::clone(&release);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, write) = stream.into_split();
        let shim = FlushShim {
            release: shim_release,
        };
        let _ = AsyncMysqlIntermediary::run_on(shim, read, write).await;
    });

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    let caps = CLIENT_PROTOCOL_41
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_MULTI_STATEMENTS
        | CLIENT_MULTI_RESULTS;
    let first = handshake_response_with(caps, "u", "mysql_native_password", &[0x42; 20]);
    write_packet(&mut stream, 1, &first).await;
    let (_seq, payload) = read_packet(&mut stream).await;
    assert_eq!(payload[0], 0x00);

    let mut body = vec![0x03];
    body.extend_from_slice(b"a; b");
    write_packet(&mut stream, 0, &body).await;
    // The shim is blocked until release, so this OK must have been flushed early.
    let (_seq, ok1) =
        tokio::time::timeout(std::time::Duration::from_secs(2), read_packet(&mut stream))
            .await
            .expect("first OK must arrive before the shim finishes");
    assert_eq!(ok1[0], 0x00);
    assert_eq!(ok1[1], 1, "affected rows of the first result");
    let status = u16::from_le_bytes([ok1[3], ok1[4]]);
    assert_eq!(status, 0x000a, "AUTOCOMMIT and MORE_RESULTS_EXISTS");

    release.notify_one();
    let (_seq, ok2) = read_packet(&mut stream).await;
    assert_eq!(ok2[0], 0x00);
    assert_eq!(ok2[1], 2);
    let status = u16::from_le_bytes([ok2[3], ok2[4]]);
    assert_eq!(status, 0x0002, "AUTOCOMMIT");
}

/// `slow` waits until either the disconnect hook or the test releases it and
/// records which one happened; other queries complete immediately.
struct DisconnectShim {
    cancel: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    entered: Arc<tokio::sync::Notify>,
    log: Arc<Mutex<Vec<String>>>,
}

#[async_trait]
impl<W: AsyncWrite + Send + Unpin> AsyncMysqlShim<W> for DisconnectShim {
    type Error = io::Error;

    fn salt(&self) -> [u8; 20] {
        SHIM_SALT
    }

    async fn authenticate(
        &self,
        _auth_plugin: &str,
        _username: &[u8],
        _salt: &[u8],
        auth_data: &[u8],
    ) -> bool {
        auth_data == [0x42; 20]
    }

    async fn on_prepare<'a>(
        &'a mut self,
        _query: &'a str,
        info: StatementMetaWriter<'a, W>,
    ) -> io::Result<()> {
        info.reply(1, &[], &[]).await
    }

    async fn on_execute<'a>(
        &'a mut self,
        _id: u32,
        _params: ParamParser<'a>,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        results.completed(Default::default()).await
    }

    async fn on_close<'a>(&'a mut self, _stmt: u32)
    where
        W: 'async_trait,
    {
    }

    async fn on_query<'a>(
        &'a mut self,
        query: &'a str,
        results: QueryResultWriter<'a, W>,
    ) -> io::Result<()> {
        if query == "slow" {
            self.entered.notify_one();
            let outcome = tokio::select! {
                _ = self.cancel.notified() => "slow:cancelled",
                _ = self.release.notified() => "slow:done",
            };
            self.log.lock().unwrap().push(outcome.to_owned());
        } else {
            self.log.lock().unwrap().push(query.to_owned());
        }
        results.completed(Default::default()).await
    }

    async fn on_init<'a>(
        &'a mut self,
        _schema: &'a str,
        writer: InitWriter<'a, W>,
    ) -> io::Result<()> {
        writer.ok().await
    }
}

struct DisconnectHarness {
    port: u16,
    fired: Arc<std::sync::atomic::AtomicUsize>,
    release: Arc<tokio::sync::Notify>,
    entered: Arc<tokio::sync::Notify>,
    log: Arc<Mutex<Vec<String>>>,
    done: tokio::sync::oneshot::Receiver<()>,
}

async fn start_disconnect_shim() -> DisconnectHarness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cancel = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let log = Arc::new(Mutex::new(Vec::new()));
    let (done_tx, done) = tokio::sync::oneshot::channel();
    let hook = {
        let fired = Arc::clone(&fired);
        let cancel = Arc::clone(&cancel);
        DisconnectHook::new(move || {
            fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            cancel.notify_one();
        })
    };
    let shim = DisconnectShim {
        cancel,
        release: Arc::clone(&release),
        entered: Arc::clone(&entered),
        log: Arc::clone(&log),
    };
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, write) = stream.into_split();
        let opts = IntermediaryOptions {
            on_disconnect: Some(hook),
            ..Default::default()
        };
        let _ = AsyncMysqlIntermediary::run_with_options(shim, read, write, &opts).await;
        let _ = done_tx.send(());
    });
    DisconnectHarness {
        port,
        fired,
        release,
        entered,
        log,
        done,
    }
}

async fn login_for_queries(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _greeting = read_packet(&mut stream).await;
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
    let first = handshake_response_with(caps, "u", "mysql_native_password", &[0x42; 20]);
    write_packet(&mut stream, 1, &first).await;
    let (_seq, payload) = read_packet(&mut stream).await;
    assert_eq!(payload[0], 0x00);
    stream
}

fn frame(seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_le_bytes().to_vec();
    out[3] = seq;
    out.extend_from_slice(payload);
    out
}

fn com_query(sql: &str) -> Vec<u8> {
    let mut body = vec![0x03];
    body.extend_from_slice(sql.as_bytes());
    frame(0, &body)
}

async fn wait_done(done: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::timeout(std::time::Duration::from_secs(5), done)
        .await
        .expect("connection did not end")
        .unwrap();
}

#[tokio::test]
async fn disconnect_hook_fires_when_the_client_closes_during_a_query() {
    let h = start_disconnect_shim().await;
    let mut stream = login_for_queries(h.port).await;
    stream.write_all(&com_query("slow")).await.unwrap();
    h.entered.notified().await;
    drop(stream);
    wait_done(h.done).await;
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(*h.log.lock().unwrap(), vec!["slow:cancelled".to_owned()]);
}

#[tokio::test]
async fn disconnect_hook_fires_on_a_buffered_com_quit() {
    let h = start_disconnect_shim().await;
    let mut stream = login_for_queries(h.port).await;
    stream.write_all(&com_query("slow")).await.unwrap();
    h.entered.notified().await;
    stream.write_all(&frame(0, &[0x01])).await.unwrap();
    // The server then reads the buffered COM_QUIT and closes the connection.
    wait_done(h.done).await;
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(*h.log.lock().unwrap(), vec!["slow:cancelled".to_owned()]);
    let _ = stream.read_to_end(&mut Vec::new()).await;
}

#[tokio::test]
async fn pipelined_query_does_not_fire_the_hook_and_still_runs() {
    let h = start_disconnect_shim().await;
    let mut stream = login_for_queries(h.port).await;
    stream.write_all(&com_query("slow")).await.unwrap();
    h.entered.notified().await;
    // Sent while "slow" runs, so read-ahead reads it from the socket. It must
    // not cancel.
    stream.write_all(&com_query("next")).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    h.release.notify_one();
    let (_seq, ok1) = read_packet(&mut stream).await;
    assert_eq!(ok1[0], 0x00);
    let (_seq, ok2) = read_packet(&mut stream).await;
    assert_eq!(ok2[0], 0x00);
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        *h.log.lock().unwrap(),
        vec!["slow:done".to_owned(), "next".to_owned()]
    );
    // After pipelined data read-ahead stops, so a later close is not reported
    // during this query; it ends the connection normally afterwards.
    drop(stream);
    wait_done(h.done).await;
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pipelined_data_followed_by_close_is_not_reported_during_the_query() {
    let h = start_disconnect_shim().await;
    let mut stream = login_for_queries(h.port).await;
    stream.write_all(&com_query("slow")).await.unwrap();
    h.entered.notified().await;
    stream.write_all(&com_query("next")).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(stream);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 0);
    h.release.notify_one();
    wait_done(h.done).await;
    assert_eq!(h.log.lock().unwrap()[0], "slow:done");
}

#[tokio::test]
async fn incomplete_packet_stops_read_ahead_without_firing() {
    let h = start_disconnect_shim().await;
    let mut stream = login_for_queries(h.port).await;
    stream.write_all(&com_query("slow")).await.unwrap();
    h.entered.notified().await;
    // Header of a possible COM_QUIT without its body: not a disconnect.
    stream.write_all(&[0x01, 0x00, 0x00, 0x00]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    stream.write_all(&[0x01]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(h.fired.load(std::sync::atomic::Ordering::SeqCst), 0);
    h.release.notify_one();
    let (_seq, ok) = read_packet(&mut stream).await;
    assert_eq!(ok[0], 0x00);
    // The completed COM_QUIT is then handled as a normal command.
    wait_done(h.done).await;
    assert_eq!(*h.log.lock().unwrap(), vec!["slow:done".to_owned()]);
}
