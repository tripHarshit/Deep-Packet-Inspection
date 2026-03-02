
# Deep Packet Inspection (DPI) Engine – Java 21, Multi-Threaded

## Project Overview
High-performance Deep Packet Inspection engine in Java 21, featuring a modern multi-threaded pipeline and REST API via Spring Boot. Supports real-time traffic analysis, dynamic rule management, and efficient PCAP processing.

## System Architecture

**Packet Pipeline:**

```
┌────────────────────┐
│  PcapFileReader    │  (reads .pcap, Pcap4j)
└─────────┬──────────┘
               │
               ▼
    Consistent Hash (FiveTuple)
               │
               ▼
┌────────────────────┐
│  LoadBalancer(s)   │  (Consistent Hashing)
└─────────┬──────────┘
               │
               ▼
┌────────────────────┐
│ FastPathProcessor  │  (Stateful Inspection)
└─────────┬──────────┘
               │
               ▼
┌────────────────────┐
│ Output Queue       │
└─────────┬──────────┘
               │
               ▼
┌────────────────────┐
│ PcapFileWriter     │  (Virtual Thread)
└────────────────────┘
```

**Threading Model:**
- Consistent Hashing on FiveTuple ensures all packets of a connection are always processed by the same FastPath thread (flow affinity).
- LoadBalancers and FastPathProcessors run as dedicated threads; output writing uses Java 21 Virtual Threads for high throughput.

## Key Features

- **Java 21:**
   - Uses Java Records (e.g., `FiveTuple`) for immutable flow keys.
   - Virtual Threads for non-blocking, scalable output writing.
- **Multi-Threaded Pipeline:**
   - Consistent hashing for flow affinity and parallelism.
   - Each FastPathProcessor maintains its own connection state (no locking needed).
- **Manual Protocol Parsing:**
   - TLS SNI, HTTP Host, DNS, and QUIC parsing done manually (no heavy libraries).
- **Spring Boot REST API:**
   - `/api/dpi/stats` – Real-time statistics
   - `/api/rules` – Dynamic rule management (block/unblock IP, domain, port, app)

## Getting Started

1. **Build:**
    ```sh
    ./mvnw clean package -DskipTests
    ```
2. **Run as CLI:**
    ```sh
    java -jar target/DeepPacketInspection-0.0.1-SNAPSHOT.jar <input.pcap> [output.pcap] [rules.txt]
    ```
    - `input.pcap`: Input file (required)
    - `output.pcap`: Output file (default: output.pcap)
    - `rules.txt`: Optional rules file
3. **Run as Web API:**
    ```sh
    java -jar target/DeepPacketInspection-0.0.1-SNAPSHOT.jar
    ```
    - Access REST endpoints at `http://localhost:8080/api/`

## API Reference

- **/api/dpi/stats** – Get live DPI statistics (JSON)
- **/api/rules** – List, add, or remove filtering rules (IP, domain, port, app)

---

**Architecture Visual Summary:**

```
            ┌─────────────────┐
            │  Reader Thread  │
            │  (PcapReader)   │
            └────────┬────────┘
             │
      ┌──────────────┴──────────────┐
      │ Consistent Hash (FiveTuple) │
      ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (LoadBalancer) │           │  (LoadBalancer) │
    └────────┬────────┘           └────────┬────────┘
         │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % n     │               │hash % n     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(FastPath) │ │(FastPath) │   │(FastPath) │ │(FastPath) │
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
              │
              ▼
      ┌───────────────────────┐
      │   Output Queue        │
      └───────────┬───────────┘
              │
              ▼
      ┌───────────────────────┐
      │  Output Writer Thread │
      │  (Virtual Thread)     │
      └───────────────────────┘
```
* Consistent Hash: `fiveTuple.hashCode() % numLoadBalancers` (LB assignment), then `% fpsPerLb` (FP assignment)
   ```sh
   java -jar target/DeepPacketInspection-0.0.1-SNAPSHOT.jar
   ```
3. **API Endpoints**
   - `POST /api/dpi/process` — Upload and process a PCAP file
   - `GET /api/dpi/stats` — Get processing stats
   - `GET /api/dpi/report` — Get a report of blocked/forwarded packets
   - `GET /api/dpi/output` — Download the filtered PCAP file
   - `POST /api/rules/block` — Block a rule (IP/domain/port/app)
   - `POST /api/rules/unblock` — Unblock a rule
   - `POST /api/rules/block-bulk` — Block multiple rules
   - `POST /api/rules/unblock-bulk` — Unblock multiple rules
   - `GET /api/rules/list` — List all rules

## Postman Testing Flow

1. **Upload a PCAP file**
   - Method: POST
   - URL: `http://localhost:8080/api/dpi/process`
   - Body: form-data, key=`file`, value=`<your .pcap file>`

2. **Block/Unblock Rules**
   - POST to `/api/rules/block` or `/api/rules/unblock` with JSON body:
     ```json
     { "type": "ip", "value": "1.2.3.4" }
     ```
   - For bulk, use `/api/rules/block-bulk` or `/api/rules/unblock-bulk` with:
     ```json
     { "type": "ip", "values": ["1.2.3.4", "5.6.7.8"] }
     ```

3. **Check Stats/Report**
   - GET `/api/dpi/stats` and `/api/dpi/report`

4. **Download Output**
   - GET `/api/dpi/output` to download the filtered PCAP file

---

For more details, see the code and comments in the respective files. This README covers the essentials to get started and test the DPI engine.
