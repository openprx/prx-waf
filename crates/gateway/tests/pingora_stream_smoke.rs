//! A real TCP connection wrapped in Pingora's L4 `Stream` must carry bytes.
//!
//! Pingora 0.9.0 built every stream with a zero-capacity `BufStream`, which
//! tokio 1.54 rejects with "capacity must be greater than zero", so a proxy
//! on that pair drops every accepted and every upstream connection. No other
//! test in the workspace drives a Pingora stream, so a dependency update that
//! reintroduces the mismatch would otherwise pass the whole unit-test gate.

use pingora_core::protocols::l4::stream::Stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn pingora_stream_round_trips_bytes_over_a_real_connection() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut stream: Stream = tcp.into();
        let mut buf = [0_u8; 5];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    });

    let mut client: Stream = TcpStream::connect(addr).await?.into();
    client.write_all(b"hello").await?;
    client.flush().await?;
    let mut echoed = [0_u8; 5];
    client.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"hello");
    server.await??;
    Ok(())
}
