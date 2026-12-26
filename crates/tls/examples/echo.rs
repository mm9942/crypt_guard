//! A client and a server in one program, connected over local TCP. The
//! server answers in upper case. In real use they are two programs.
//! Run it with: `cargo run -p crypt_guard_tls --example echo`

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypt_guard_tls::{Endpoint, Freshness, PeerId, PinnedPeers, Profile, SeedSigner};

const TIMEOUT: Duration = Duration::from_secs(10);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. The profile: what both sides must agree on. `for_application`
    //    derives every protocol label from one name of your choice.
    let profile = Profile::for_application("example.org/echo", Freshness::DEFAULT)?;

    // 2. Names. An identifier is just a name; the pinned key gives it meaning.
    let server_name = PeerId::new("echo-server")?;
    let client_name = PeerId::new("echo-client")?;

    // 3. Keys. Each side has a 32-byte secret seed. A real program creates
    //    it once and stores it where secrets belong.
    let server_key = SeedSigner::from_seed(&*SeedSigner::generate_seed()?)?;
    let client_key = SeedSigner::from_seed(&*SeedSigner::generate_seed()?)?;

    // 4. Pins. Each side must already know the other's PUBLIC key. Getting
    //    it there safely (QR code, pairing code) is your job: there is no
    //    certificate authority and no trust on first sight.
    let server_pins = PinnedPeers::new();
    server_pins.pin(client_name.clone(), &client_key.public_key())?;
    let client_pins = PinnedPeers::new();
    client_pins.pin(server_name.clone(), &server_key.public_key())?;

    // 5. Endpoints: profile + own name + own key + accepted peers.
    let server = Endpoint::new(
        profile.clone(),
        server_name.clone(),
        Arc::new(server_key),
        Arc::new(server_pins),
    )?;
    let client = Endpoint::new(
        profile,
        client_name,
        Arc::new(client_key),
        Arc::new(client_pins),
    )?;

    // 6. The server: accept one TCP connection, then run the handshake.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let server_thread = std::thread::spawn(move || -> Result<(), crypt_guard_tls::Error> {
        let (socket, _) = listener.accept()?;
        // The socket timeouts make sure a silent peer cannot block forever.
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        // `accept` returns only after the client proved who it is.
        let mut channel = server.accept(socket, Some(Instant::now() + TIMEOUT))?;
        println!("server: authenticated peer is {}", channel.peer());
        let mut buffer = [0u8; 1024];
        loop {
            let count = channel.read(&mut buffer)?;
            if count == 0 {
                break; // the client closed the channel
            }
            channel.write_all(&buffer[..count].to_ascii_uppercase())?;
            channel.flush()?;
        }
        channel.close()?;
        Ok(())
    });

    // 7. The client: connect, saying whom it expects on the other end.
    let socket = TcpStream::connect(address)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let mut channel = client.connect(socket, &server_name, Some(Instant::now() + TIMEOUT))?;
    println!("client: authenticated peer is {}", channel.peer());

    // 8. From here on the channel is an ordinary `Read + Write` stream.
    channel.write_all(b"hello over a post-quantum channel")?;
    channel.flush()?;
    let mut answer = [0u8; 1024];
    let count = channel.read(&mut answer)?;
    println!(
        "client: server answered {:?}",
        String::from_utf8_lossy(&answer[..count])
    );

    // 9. Close cleanly, then wait for the server thread.
    channel.close()?;
    server_thread
        .join()
        .map_err(|_| "server thread panicked")??;
    Ok(())
}
