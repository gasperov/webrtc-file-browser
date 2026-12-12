use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use tokio::net::TcpListener;
use tracing::{error, info};
use webrtc_file_browser::session::Folders;
use webrtc_file_browser::{net, peer, signal};

const USAGE: &str = "\
usage: webrtc-file-browser [all | signal | peer] [options]

  all      signal server and peer in one process (default)
  signal   web server only: hosts the page, relays offers and answers
  peer     WebRTC peer only: takes offers from a signal server

options:
  --http <addr>    signal: listen address         (default 0.0.0.0:8080)
  --server <url>   peer: signal server URL         (default http://127.0.0.1:8080,
                                                    in `all`: this process)
  --ip <addr>      peer: IP advertised to browsers (default: this machine's LAN IP)
  --dir <path>     peer: folder for files from browsers (default tmp/received)
  --share <path>   peer: folder browsers may download from (default tmp/shared)

Peer console: a line of text goes to every browser, /list shows sessions.
Logging: RUST_LOG, e.g. RUST_LOG=webrtc_file_browser=debug,str0m=info
";

enum Mode {
    All,
    Signal,
    Peer,
}

struct Args {
    mode: Mode,
    http: SocketAddr,
    server: Option<String>,
    ip: Option<IpAddr>,
    folders: Folders,
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            std::process::exit(2);
        }
    };
    init_log();
    if let Err(e) = run(args).await {
        error!("{e}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> webrtc_file_browser::Result<()> {
    match args.mode {
        Mode::Signal => signal::serve(listen(args.http).await?).await,
        Mode::Peer => {
            let server = args.server.unwrap_or_else(|| "http://127.0.0.1:8080".into());
            peer::run(peer_config(server, args.ip, args.folders)?).await
        }
        Mode::All => {
            let listener = listen(args.http).await?;
            let server = args.server.unwrap_or_else(|| {
                // Talk to our own server over loopback: same path as a separate process.
                let addr = listener.local_addr().expect("bound listener");
                let ip = if addr.ip().is_unspecified() { Ipv4Addr::LOCALHOST.into() } else { addr.ip() };
                format!("http://{}", SocketAddr::new(ip, addr.port()))
            });
            tokio::spawn(async move {
                if let Err(e) = signal::serve(listener).await {
                    error!("signal server: {e}");
                }
            });
            peer::run(peer_config(server, args.ip, args.folders)?).await
        }
    }
}

fn peer_config(server: String, ip: Option<IpAddr>, folders: Folders) -> webrtc_file_browser::Result<peer::Config> {
    let ip = match ip {
        Some(ip) => ip,
        None => net::lan_ip()?,
    };
    let server = server.trim_end_matches('/').to_string();
    Ok(peer::Config { server, ip, folders, console: Some(Box::new(tokio::io::stdin())) })
}

async fn listen(addr: SocketAddr) -> webrtc_file_browser::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    if addr.ip().is_unspecified() {
        info!("signal: open http://localhost:{}/", addr.port());
        if let Ok(ip) = net::lan_ip() {
            info!("signal:   or http://{}/ from other machines", SocketAddr::new(ip, addr.port()));
        }
    } else {
        info!("signal: open http://{addr}/");
    }
    Ok(listener)
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        mode: Mode::All,
        http: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8080)),
        server: None,
        ip: None,
        folders: Folders {
            received: PathBuf::from("tmp").join("received"),
            shared: PathBuf::from("tmp").join("shared"),
        },
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "all" => args.mode = Mode::All,
            "signal" => args.mode = Mode::Signal,
            "peer" => args.mode = Mode::Peer,
            "--http" => args.http = value()?.parse().map_err(|e| format!("--http: {e}"))?,
            "--server" => args.server = Some(value()?),
            "--ip" => args.ip = Some(value()?.parse().map_err(|e| format!("--ip: {e}"))?),
            "--dir" => args.folders.received = value()?.into(),
            "--share" => args.folders.shared = value()?.into(),
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    Ok(args)
}

fn init_log() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("webrtc_file_browser=info,str0m=warn,dimpl=warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}
