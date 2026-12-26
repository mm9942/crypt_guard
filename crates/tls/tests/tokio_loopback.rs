//! Async loopback over `tokio::io::duplex` (feature `tokio`).

#[macro_use]
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::{
    client_id, endpoint_pair, pins, server_id, test_profile, TestError, TestResult, SERVER_SEED,
};
use crypt_guard_tls::{
    AsyncChannel, AsyncProofSigner, Endpoint, Error, PeerId, ProofSigner, SeedSigner, SignFuture,
    Transcript,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const TIMEOUT: Duration = Duration::from_secs(60);

async fn connected(
    client: &Endpoint,
    server: &Endpoint,
) -> Result<(AsyncChannel<DuplexStream>, AsyncChannel<DuplexStream>), TestError> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = server.clone();
    let serving = tokio::spawn(async move { server.accept_async(server_io, TIMEOUT).await });
    let client_channel = client
        .connect_async(client_io, &server_id()?, TIMEOUT)
        .await?;
    let server_channel = serving
        .await
        .map_err(|_| TestError::from("server task panicked"))??;
    Ok((client_channel, server_channel))
}

#[tokio::test]
async fn loopback_over_tokio_duplex() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (mut client_channel, mut server_channel) = connected(&client, &server).await?;
    ensure!(
        client_channel.peer() == &server_id()?,
        "client sees {:?}",
        client_channel.peer()
    );
    ensure!(
        server_channel.peer() == &client_id()?,
        "server sees {:?}",
        server_channel.peer()
    );

    client_channel.write_all(b"ping").await?;
    client_channel.flush().await?;
    let mut request = [0u8; 4];
    server_channel.read_exact(&mut request).await?;
    ensure!(&request == b"ping", "request");
    server_channel.write_all(b"pong").await?;
    server_channel.flush().await?;
    let mut answer = [0u8; 4];
    client_channel.read_exact(&mut answer).await?;
    ensure!(&answer == b"pong", "answer");

    // Exporter agreement and refusal of the binding's own label.
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    client_channel.export(b"EXPORTER-test-application", b"", &mut a)?;
    server_channel.export(b"EXPORTER-test-application", b"", &mut b)?;
    ensure!(a == b && a != [0u8; 32], "exporter values differ");
    ensure!(
        matches!(
            client_channel.export(profile.exporter_label(), profile.exporter_context(), &mut a),
            Err(Error::InvalidArgument(_))
        ),
        "the binding's label and context were exported"
    );

    // Clean close: the other side reads end of stream.
    let _carrier = client_channel.close().await?;
    let mut rest = Vec::new();
    server_channel.read_to_end(&mut rest).await?;
    ensure!(rest.is_empty(), "unexpected data after close");
    Ok(())
}

#[tokio::test]
async fn the_channel_can_be_split() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;
    let (client_channel, mut server_channel) = connected(&client, &server).await?;
    let (mut reader, mut writer) = tokio::io::split(client_channel);

    // One task writes while another reads: full duplex.
    let writing = tokio::spawn(async move {
        writer.write_all(&vec![0x42; 200_000]).await?;
        writer.flush().await?;
        Ok::<_, std::io::Error>(writer)
    });
    let echoing = tokio::spawn(async move {
        let mut buffer = vec![0u8; 200_000];
        server_channel.read_exact(&mut buffer).await?;
        server_channel.write_all(&buffer).await?;
        server_channel.flush().await?;
        Ok::<_, std::io::Error>(())
    });
    let mut echoed = vec![0u8; 200_000];
    reader.read_exact(&mut echoed).await?;
    ensure!(echoed.iter().all(|b| *b == 0x42), "echo corrupted");
    writing
        .await
        .map_err(|_| TestError::from("writer task panicked"))??;
    echoing
        .await
        .map_err(|_| TestError::from("echo task panicked"))??;
    Ok(())
}

/// A signer that must be awaited (it yields to the runtime first), as a
/// remote key service would be.
struct RemoteSigner {
    key: SeedSigner,
    calls: Arc<AtomicUsize>,
}

impl AsyncProofSigner for RemoteSigner {
    fn sign<'a>(&'a self, transcript: &'a Transcript) -> SignFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.key.sign(transcript)
        })
    }
}

#[tokio::test]
async fn async_signer_is_awaited() -> TestResult {
    let profile = test_profile()?;
    let (client, _) = endpoint_pair(&profile)?;
    let (_, server_pins) = pins()?;
    let calls = Arc::new(AtomicUsize::new(0));
    // The blocking signer of this endpoint would fail; the async paths must
    // use the async signer instead.
    let blocking_never_used = crypt_guard_tls::SignerFn::new(|_: &Transcript| {
        Err(crypt_guard_tls::SignError::new(
            "blocking signer used on the async path",
        ))
    });
    let server = Endpoint::new(
        profile,
        server_id()?,
        Arc::new(blocking_never_used),
        server_pins,
    )?
    .with_async_signer(Arc::new(RemoteSigner {
        key: SeedSigner::from_seed(&SERVER_SEED)?,
        calls: calls.clone(),
    }));
    let (client_channel, server_channel) = connected(&client, &server).await?;
    ensure!(client_channel.peer() == &server_id()?, "peer");
    ensure!(server_channel.peer() == &client_id()?, "peer");
    ensure!(calls.load(Ordering::SeqCst) == 1, "async signer calls");
    Ok(())
}

#[tokio::test]
async fn failures_are_reported_and_the_peer_is_told_nothing() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    // Unknown server name: refused before any I/O.
    let (io, mut other_end) = tokio::io::duplex(1024);
    let result = client
        .connect_async(io, &PeerId::new("server-unknown")?, TIMEOUT)
        .await;
    ensure!(
        matches!(result, Err(Error::PeerRejected)),
        "unknown server dialled"
    );
    let mut probe = [0u8; 1];
    ensure!(other_end.read(&mut probe).await? == 0, "bytes were sent");

    // A client with the wrong key.
    let impostor = Endpoint::new(
        profile.clone(),
        client_id()?,
        Arc::new(SeedSigner::from_seed(&[6; 32])?),
        pins()?.0,
    )?;
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let accepting = server.clone();
    let serving =
        tokio::spawn(async move { accepting.accept_async(server_io, TIMEOUT).await.map(|_| ()) });
    let client_result = impostor
        .connect_async(client_io, &server_id()?, TIMEOUT)
        .await
        .map(|_| ());
    let server_result = serving
        .await
        .map_err(|_| TestError::from("server task panicked"))?;
    ensure!(
        matches!(server_result, Err(Error::PeerRejected)),
        "server: {server_result:?}"
    );
    ensure!(
        matches!(client_result, Err(Error::RejectedByPeer)),
        "client: {client_result:?}"
    );

    // Blocking and async endpoints speak the same protocol: an async client
    // against a blocking server over a real socket.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let blocking_server = server.clone();
    let serving = std::thread::spawn(move || -> Result<PeerId, TestError> {
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let channel = blocking_server.accept(socket, Some(std::time::Instant::now() + TIMEOUT))?;
        Ok(channel.peer().clone())
    });
    let socket = std::net::TcpStream::connect(address)?;
    socket.set_nonblocking(true)?;
    let socket = tokio::net::TcpStream::from_std(socket)?;
    let channel = client.connect_async(socket, &server_id()?, TIMEOUT).await?;
    ensure!(channel.peer() == &server_id()?, "peer");
    let seen = tokio::task::spawn_blocking(move || common::join(serving))
        .await
        .map_err(|_| TestError::from("join task panicked"))???;
    ensure!(seen == client_id()?, "server saw {seen:?}");
    Ok(())
}
