//! A request body and its response travel independently: neither direction
//! waits for the other one's reader.
//!
//! The relay used to stop reading an endpoint while its own write to that
//! endpoint was blocked. An origin that streams a long answer before it reads
//! the rest of the upload, or a client that finishes its upload before it
//! reads the answer, then waited for the gateway while the gateway waited for
//! it, for good. Upgraded connections have the same cases in
//! `websocket_passthrough.rs`.
//!
//! Every HTTP/1.1 case runs the same exchange without the gateway first, which
//! shows that the two endpoints do not block each other by themselves.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{
    ANSWER_FIRST_TARGET, BROWSER_UA, Fallible, HOST, Origin, STREAMS_BOTH_TARGET, TURN_BYTES, TestResult, find,
    plain_engine, runtime, start_proxy,
};

/// How long either side may go without moving a byte.
const STALL: Duration = Duration::from_secs(10);

/// An upload below the 10 MiB body ceiling and above what the sockets towards
/// an endpoint that does not read hold.
const UPLOAD: usize = 9 * 1024 * 1024;

/// How the client drives its connection.
#[derive(Clone, Copy)]
enum Client {
    /// Uploads on one thread and reads the answer on another.
    Duplex,
    /// Uploads everything, then reads the answer.
    UploadFirst,
}

/// How the client frames its body.
#[derive(Debug, Clone, Copy)]
enum Framing {
    Length,
    Chunked,
}

fn upload(stream: &mut TcpStream, framing: Framing) -> std::io::Result<()> {
    let chunk = vec![b'z'; 64 * 1024];
    for _ in 0..UPLOAD / chunk.len() {
        if matches!(framing, Framing::Chunked) {
            write!(stream, "{:x}\r\n", chunk.len())?;
        }
        stream.write_all(&chunk)?;
        if matches!(framing, Framing::Chunked) {
            stream.write_all(b"\r\n")?;
        }
    }
    if matches!(framing, Framing::Chunked) {
        stream.write_all(b"0\r\n\r\n")?;
    }
    Ok(())
}

/// Read one response and return how many body bytes arrived.
fn download(stream: &mut TcpStream) -> Result<usize, String> {
    let mut received = Vec::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    let body_start = loop {
        if let Some(i) = find(&received, b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err("closed before the end of the head".into()),
            Ok(n) => received.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) => return Err(format!("no response head: {e}")),
        }
    };
    if !received.starts_with(b"HTTP/1.1 200") {
        return Err(format!("unexpected answer: {}", String::from_utf8_lossy(&received)));
    }
    let mut seen = received.len() - body_start;
    while seen < TURN_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => seen += n,
            Err(e) => return Err(format!("the answer stopped after {seen} bytes: {e}")),
        }
    }
    Ok(seen)
}

/// Run one exchange against `port`; both bodies must arrive complete.
fn exchange(origin: &Origin, port: u16, target: &str, client: Client, framing: Framing) -> TestResult {
    let before = origin.received(target).len();
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(STALL))?;
    stream.set_write_timeout(Some(STALL))?;
    let framing_line = match framing {
        Framing::Length => format!("Content-Length: {UPLOAD}"),
        Framing::Chunked => "Transfer-Encoding: chunked".to_owned(),
    };
    write!(
        stream,
        "POST {target} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {BROWSER_UA}\r\n\
         Content-Type: application/octet-stream\r\n{framing_line}\r\n\r\n"
    )?;
    let seen = match client {
        Client::Duplex => {
            let mut reader = stream.try_clone()?;
            let answer = std::thread::spawn(move || download(&mut reader));
            let sent = upload(&mut stream, framing);
            let seen = answer.join().map_err(|_| "the reader panicked")??;
            sent.map_err(|e| format!("the upload stopped: {e}"))?;
            seen
        }
        Client::UploadFirst => {
            upload(&mut stream, framing).map_err(|e| format!("the upload stopped: {e}"))?;
            download(&mut stream)?
        }
    };
    assert_eq!(seen, TURN_BYTES, "the client has the whole answer");
    let deadline = Instant::now() + STALL;
    while origin.received(target).len() == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let requests = origin.received(target);
    let request = requests
        .get(before)
        .ok_or("the origin never had the whole request body")?;
    assert!(request.body.len() >= UPLOAD, "the origin has the whole upload");
    Ok(())
}

/// Directly, then through the gateway in both framings.
fn both_ways(target: &str, client: Client) -> TestResult {
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    exchange(&origin, origin.port, target, client, Framing::Length).map_err(|e| format!("without the gateway: {e}"))?;
    for framing in [Framing::Length, Framing::Chunked] {
        exchange(&origin, gateway.port, target, client, framing)
            .map_err(|e| format!("through the gateway, {framing:?}: {e}"))?;
    }
    Ok(())
}

#[test]
fn an_origin_that_answers_before_it_reads_the_upload_gets_both_through() -> TestResult {
    both_ways(ANSWER_FIRST_TARGET, Client::Duplex)
}

#[test]
fn a_client_that_uploads_before_it_reads_the_answer_gets_both_through() -> TestResult {
    both_ways(STREAMS_BOTH_TARGET, Client::UploadFirst)
}

/// The same over HTTP/2: the client grants no window for the answer until its
/// upload is done.
#[test]
fn an_http2_client_that_uploads_before_it_reads_the_answer_gets_both_through() -> TestResult {
    const CHUNK: usize = 16 * 1024;
    let origin = Origin::start()?;
    let engine = plain_engine()?;
    let router = std::sync::Arc::new(gateway::router::HostRouter::new());
    router.register(&common::site(origin.port));
    let gateway = common::start_gateway_with(
        || gateway::proxy::WafProxy::new(std::sync::Arc::clone(&router), std::sync::Arc::clone(&engine)),
        true,
    )?;
    let exchange = async {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", gateway.port)).await?;
        // Or each small window update waits for the delayed acknowledgement of
        // the one before it, and 64 MiB take ten seconds.
        tcp.set_nodelay(true)?;
        let (client, connection) = h2::client::handshake(tcp).await?;
        tokio::spawn(async move {
            let _closed = connection.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://{HOST}{STREAMS_BOTH_TARGET}"))
            .header("user-agent", BROWSER_UA)
            .header("content-type", "application/octet-stream")
            .header("content-length", UPLOAD)
            .body(())?;
        let (response, mut body) = client.ready().await?.send_request(request, false)?;
        let mut left = UPLOAD;
        while left > 0 {
            body.reserve_capacity(left.min(CHUNK));
            let granted = std::future::poll_fn(|cx| body.poll_capacity(cx));
            let granted = tokio::time::timeout(STALL, granted)
                .await
                .map_err(|_| format!("the upload stopped with {left} bytes left"))?
                .ok_or("the stream closed")??;
            let n = granted.min(left);
            left -= n;
            body.send_data(Bytes::from(vec![b'z'; n]), left == 0)?;
        }
        let response = response.await?;
        assert_eq!(response.status(), 200);
        let mut answer = response.into_body();
        let mut seen = 0_usize;
        while let Some(data) = tokio::time::timeout(STALL, answer.data())
            .await
            .map_err(|_| format!("the answer stopped after {seen} bytes"))?
        {
            let data = data?;
            seen += data.len();
            answer.flow_control().release_capacity(data.len())?;
        }
        assert_eq!(seen, TURN_BYTES, "the client has the whole answer");
        Fallible::Ok(())
    };
    runtime()?.block_on(exchange)?;
    let request = origin.received(STREAMS_BOTH_TARGET);
    assert_eq!(
        request.first().map(|r| r.body.len()),
        Some(UPLOAD),
        "the origin has the whole upload"
    );
    Ok(())
}

/// A refusal of the request body while the origin's answer is under way cuts
/// the connection. The WAF's own page must not land inside that answer, where
/// the client would take it for the origin's bytes.
#[test]
fn a_body_refused_during_the_answer_leaves_no_trace_in_the_answer() -> TestResult {
    const OVER_THE_CEILING: usize = 11 * 1024 * 1024;
    let origin = Origin::start()?;
    let gateway = start_proxy(&plain_engine()?, origin.port, |_| {})?;
    let mut stream = TcpStream::connect(("127.0.0.1", gateway.port))?;
    stream.set_read_timeout(Some(STALL))?;
    stream.set_write_timeout(Some(STALL))?;
    write!(
        stream,
        "POST {STREAMS_BOTH_TARGET} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {BROWSER_UA}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {OVER_THE_CEILING}\r\n\r\n"
    )?;
    // Nobody reads the answer yet, so its write is blocked when the body
    // passes the ceiling. The gateway then closes the connection.
    let chunk = vec![b'z'; 64 * 1024];
    let _refused = (0..OVER_THE_CEILING / chunk.len()).try_for_each(|_| stream.write_all(&chunk));
    let mut received = Vec::new();
    let mut part = vec![0_u8; 64 * 1024];
    while let Ok(n) = stream.read(&mut part) {
        if n == 0 {
            break;
        }
        received.extend_from_slice(part.get(..n).unwrap_or_default());
    }
    let body_start = find(&received, b"\r\n\r\n").ok_or("no response head")? + 4;
    assert!(received.starts_with(b"HTTP/1.1 200"), "the origin's answer had started");
    let body = received.get(body_start..).unwrap_or_default();
    assert!(body.len() < TURN_BYTES, "the answer is cut: {} bytes", body.len());
    let foreign = body.iter().position(|&b| b != 0x5a);
    assert_eq!(foreign, None, "bytes that are not the origin's");
    assert!(origin.received(STREAMS_BOTH_TARGET).is_empty(), "the body was refused");
    Ok(())
}
