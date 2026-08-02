mod capture;
mod models;
mod protocols;

use actix_cors::Cors;
use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};
use models::{InterfaceInfo, TrafficStats};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

/// WebSocket handler — streams live packets to the browser
async fn ws_handler(
    req: HttpRequest,
    stream: web::Payload,
    tx: web::Data<broadcast::Sender<String>>,
) -> Result<HttpResponse, actix_web::Error> {
    let (response, mut session, _msg_stream) = actix_ws::handle(&req, stream)?;

    let mut rx = tx.subscribe();

    // Spawn a task that forwards broadcast messages to the WebSocket client
    actix_web::rt::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if session.text(msg).await.is_err() {
                break;
            }
        }
    });

    Ok(response)
}

/// GET /api/interfaces — list all available network interfaces
async fn list_interfaces() -> HttpResponse {
    let devices = pcap::Device::list().unwrap_or_default();
    let interfaces: Vec<InterfaceInfo> = devices
        .iter()
        .map(|d| InterfaceInfo {
            name: d.name.clone(),
            description: d.desc.clone().unwrap_or_default(),
            addresses: d.addresses.iter().map(|a| a.addr.to_string()).collect(),
        })
        .collect();
    HttpResponse::Ok().json(interfaces)
}

/// GET /api/stats — return aggregate traffic statistics
async fn get_stats(stats: web::Data<Arc<Mutex<TrafficStats>>>) -> HttpResponse {
    let s = stats.lock().unwrap().clone();
    HttpResponse::Ok().json(s)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    println!("╔══════════════════════════════════════════════════╗");
    println!("║        🛡️  NetGuard Firewall Backend             ║");
    println!("╚══════════════════════════════════════════════════╝");
    println!();

    // List available interfaces
    let devices = pcap::Device::list().unwrap_or_default();
    if devices.is_empty() {
        eprintln!("❌ No network interfaces found!");
        eprintln!("   Make sure Npcap is installed and you're running as Administrator.");
        std::process::exit(1);
    }

    println!("📡 Available network interfaces:");
    for (i, dev) in devices.iter().enumerate() {
        let desc = dev.desc.as_deref().unwrap_or("No description");
        let addrs: Vec<String> = dev.addresses.iter().map(|a| a.addr.to_string()).collect();
        println!("   [{}] {} — {} ({})", i, dev.name, desc, addrs.join(", "));
    }

    // Pick the default device (first with an IPv4 address, or the first one)
    let default_device = devices
        .iter()
        .find(|d| {
            d.addresses
                .iter()
                .any(|a| a.addr.to_string().contains('.') && !a.addr.to_string().starts_with("169.254"))
        })
        .unwrap_or(&devices[0]);

    let interface_name = default_device.name.clone();
    let desc = default_device.desc.as_deref().unwrap_or("Unknown");
    println!();
    println!("🎯 Using interface: {} ({})", interface_name, desc);
    println!();

    // Create broadcast channel for WebSocket streaming
    let (tx, _) = broadcast::channel::<String>(512);
    let tx_data = web::Data::new(tx.clone());

    // Create shared stats
    let stats = Arc::new(Mutex::new(TrafficStats::default()));
    let stats_data = web::Data::new(stats.clone());

    // Start packet capture in a background thread
    capture::start_capture(interface_name, tx, stats);

    println!("🌐 Starting HTTP server on http://0.0.0.0:8080");
    println!("   WebSocket endpoint: ws://localhost:8080/ws");
    println!("   REST API: http://localhost:8080/api/interfaces");
    println!("   REST API: http://localhost:8080/api/stats");
    println!();

    HttpServer::new(move || {
        let cors = Cors::default()
            .allow_any_origin()
            .allow_any_method()
            .allow_any_header()
            .max_age(3600);

        App::new()
            .wrap(cors)
            .app_data(tx_data.clone())
            .app_data(stats_data.clone())
            .route("/ws", web::get().to(ws_handler))
            .route("/api/interfaces", web::get().to(list_interfaces))
            .route("/api/stats", web::get().to(get_stats))
    })
    .bind("0.0.0.0:8080")?
    .run()
    .await
}
