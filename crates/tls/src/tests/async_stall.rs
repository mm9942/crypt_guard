//! Async timeouts against peers that stall before or after the TLS
//! handshake (feature `tokio`).

use std::time::{Duration, Instant};

use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::support::{endpoint_pair, ensure, server_id, test_profile, TestResult};
use crate::{tls, Error};

#[tokio::test]
async fn silent_peer_hits_the_timeout() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    let (ours, _silent) = tokio::io::duplex(64 * 1024);
    let started = Instant::now();
    let result = client
        .connect_async(ours, &server_id()?, Duration::from_millis(150))
        .await;
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "client: {:?}",
        result.map(|_| "a channel")
    );
    ensure!(started.elapsed() >= Duration::from_millis(150), "too early");

    let (ours, _silent) = tokio::io::duplex(64 * 1024);
    let result = server.accept_async(ours, Duration::from_millis(150)).await;
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "server: {:?}",
        result.map(|_| "a channel")
    );
    Ok(())
}

/// The peer completes TLS and then says nothing: the timeout also covers
/// the proof.
#[tokio::test]
async fn peer_that_stalls_after_tls_hits_the_timeout() -> TestResult {
    let profile = test_profile()?;
    let (client, server) = endpoint_pair(&profile)?;

    // Stalling server.
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(tls::server_config(&profile)?);
    let stalled = tokio::spawn(async move {
        let stream = acceptor.accept(theirs).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    });
    let result = client
        .connect_async(ours, &server_id()?, Duration::from_millis(300))
        .await;
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "client: {:?}",
        result.map(|_| "a channel")
    );
    stalled.abort();

    // Stalling client.
    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    let connector = TlsConnector::from(tls::client_config(&profile)?);
    let name = tls::server_name()?;
    let stalled = tokio::spawn(async move {
        let stream = connector.connect(name, theirs).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    });
    let result = server.accept_async(ours, Duration::from_millis(300)).await;
    ensure!(
        matches!(result, Err(Error::TimedOut)),
        "server: {:?}",
        result.map(|_| "a channel")
    );
    stalled.abort();
    Ok(())
}
