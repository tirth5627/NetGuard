# 🛡️ NetGuard: L2-L7 Network Firewall & Traffic Analyzer

NetGuard is a high-performance, local network firewall and traffic analysis tool built with Rust and TypeScript. It captures raw network packets directly from the network interface to monitor, inspect, and analyze traffic across all layers of the OSI model (L2-L7) in real-time.

---

## 🌟 How is NetGuard Different?

Traditional firewalls often hide raw packet data behind simple "allow/block" rules, while deep packet inspectors like Wireshark provide extensive forensics but can be resource-intensive for continuous monitoring. 

**NetGuard bridges this gap:**
1. **Memory-Safe Performance:** Core capture and parsing logic is written entirely in Rust, guaranteeing memory safety while handling high-throughput packet streams efficiently with zero-cost abstractions.
2. **Real-time L7 Insights:** It doesn't just stop at IP addresses and ports (L3/L4). It actively dissects Layer 7 payloads on the fly to surface application-level data (e.g., HTTP Host headers, DNS queries, TLS Server Name Indications, SSH handshakes).
3. **Decoupled Architecture:** The heavy lifting (packet capture and parsing) is executed by a blazingly fast backend, while visualization and state management are offloaded to a lightweight TypeScript client via a low-latency WebSocket connection.

---

## 🏗️ Architecture & Flowchart

NetGuard uses a two-tier architecture connected via high-speed WebSockets.

```mermaid
graph TD
    subgraph "Local Network / Internet"
        Traffic[Raw Network Traffic]
    end

    subgraph "Rust Backend (firewall-backend)"
        Npcap[Npcap Driver]
        CaptureEngine[Packet Capture Engine]
        L2L4Parser[L2-L4 Parser: MAC, IP, TCP/UDP]
        L7Dissector[L7 Dissector: HTTP, DNS, TLS, SSH]
        ActixServer[Actix-Web Server]
        WSTx[WebSocket Broadcaster]
    end

    subgraph "TypeScript Frontend (firewall-dashboard)"
        WSClient[WebSocket Client]
        State[State Manager: Stats & Ring Buffer]
        UI[Web UI: Interactive Table & Details]
    end

    Traffic -->|Intercepts| Npcap
    Npcap -->|Raw Bytes| CaptureEngine
    CaptureEngine --> L2L4Parser
    L2L4Parser --> L7Dissector
    L7Dissector -->|Structured PacketInfo| ActixServer
    ActixServer -->|JSON Stream| WSTx
    WSTx ==>|ws://localhost:8080/ws| WSClient
    WSClient --> State
    State --> UI
```

### The Data Flow:
1. **Capture:** The Rust backend uses the `pcap` crate and Npcap driver to intercept raw Ethernet frames traversing the laptop's network interface.
2. **Dissection:** The `pnet` crate parses the raw bytes into structured Layer 2 (Ethernet), Layer 3 (IPv4/IPv6), and Layer 4 (TCP/UDP/ICMP) headers.
3. **Application Layer:** Custom dissectors inspect the payload of TCP/UDP packets to identify protocols (DNS, HTTP, TLS, SSH) and extract human-readable metadata.
4. **Broadcast:** The backend serializes this structured data into JSON and broadcasts it asynchronously over a WebSocket connection using `actix-web`.
5. **Visualization:** The Vite/TypeScript frontend consumes the WebSocket stream, maintains a ring buffer of the latest packets, calculates real-time statistics, and renders the UI.

---

## ✨ Key Features

* **Real-time Packet Streaming:** View live traffic with smooth row animations.
* **Deep Packet Inspection (L2-L7):**
  * **L2:** Source/Dest MAC Addresses, EtherType.
  * **L3:** Source/Dest IPs, Protocols, TTLs.
  * **L4:** Source/Dest Ports, TCP Flags.
  * **L7:** HTTP Methods/Hosts, DNS Queries, TLS SNIs.
* **Smart Filtering:** One-click filter chips for TCP, UDP, HTTP, DNS, TLS, ARP, and ICMP.
* **Universal Search:** Search live traffic by IP, Port, Protocol, or Payload data.
* **Traffic Statistics:** Live widgets showing total packets, total data volume (auto-scaling to MB/GB), and packets-per-second rates.
* **Detail Inspector:** Click any packet to open a slide-out drawer with a complete breakdown of all headers.

---

## 🛠️ Technology Stack

**Backend:**
* **Language:** Rust
* **Core Libraries:** `actix-web` (Web/WebSocket server), `pcap` (Packet capture binding), `pnet` (Network packet parsing), `tokio` (Async runtime).
* **Driver:** Npcap (Windows packet capture driver).

**Frontend:**
* **Language:** TypeScript, HTML5, Vanilla CSS3
* **Build Tool:** Vite
* **Icons:** Lucide Icons

---

## 🚀 Prerequisites & Installation

### 1. Install Npcap (Mandatory for Windows)
NetGuard requires Npcap to bind to the network interface in promiscuous mode.
1. Download the [Npcap Installer](https://npcap.com/#download).
2. Run the installer as Administrator.
3. **CRITICAL:** Check the box that says **"Install Npcap in WinPcap API-compatible mode"** during installation.

### 2. Build the Project
*(Requires Rust and Node.js to be installed)*
```bash
# Build Backend
cd firewall-backend
cargo build --release

# Install Frontend Dependencies
cd ../firewall-dashboard
npm install
```

---

## 🏃 How to Run

Because packet capture requires low-level network access, the backend **must** be run with Administrator privileges.

### 1. Start the Backend
Open a terminal **as Administrator** and run:
```bash
cd firewall
.\start-backend.bat
```
*The backend will start an API and WebSocket server on `http://localhost:8080`.*

### 2. Start the Dashboard
Open a standard terminal and run:
```bash
cd firewall
.\start-dashboard.bat
```
*The Vite development server will start.*

### 3. View the Dashboard
Open your web browser and navigate to **http://localhost:5173**. The dashboard will automatically connect to the backend and begin streaming live packets.

---

## 📁 Project Structure

```text
firewall/
├── firewall-backend/          # Rust Backend Application
│   ├── src/
│   │   ├── main.rs            # Actix-web server and WebSocket actors
│   │   ├── capture.rs         # Pcap capture loop and packet routing
│   │   ├── protocols.rs       # Layer 7 payload dissecting logic
│   │   └── models.rs          # Data structures (PacketInfo, Stats)
│   ├── build.rs               # Linker configuration for Npcap SDK
│   └── Cargo.toml             # Rust dependencies
│
├── firewall-dashboard/        # TypeScript Frontend Application
│   ├── index.html             # Main HTML structure and UI layout
│   ├── src/
│   │   ├── main.ts            # WebSocket client, state management, DOM logic
│   │   └── style.css          # Design system, animations, glassmorphism
│   ├── package.json           # Node dependencies
│   └── tsconfig.json          # TypeScript configuration
│
├── start-backend.bat          # Helper script to launch backend
└── start-dashboard.bat        # Helper script to launch frontend
```
