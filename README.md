# Deep Packet Inspection (DPI) Spring Boot Project

## Introduction
This project is a Deep Packet Inspection (DPI) engine with a RESTful API built using Spring Boot (Java). It allows you to upload PCAP files, apply filtering rules (block/unblock IPs, domains, ports, apps), and download the filtered output. The backend includes a pure-Java PCAP parser and supports rule persistence across uploads.

## Architecture Overview

- **Spring Boot REST API**: Handles file upload, rule management, and output download.
- **DPI Engine**: Processes PCAP files, applies rules, and generates filtered output.
- **Rule Manager**: Manages block/unblock rules for IPs, domains, ports, and apps.
- **PCAP Parser**: Pure Java implementation for reading and writing PCAP files.


### Visual Overview

```
       +-------------------+
       |   REST Endpoints  |
       +-------------------+
            |
            v
       +-------------------+
       |   DPI Engine      |
       +-------------------+
        /     |      |     \
       v      v      v      v
   +-----------+ +-----------+ +-------------------+ +-------------------+
   | Load      | | Connection| |   Rule Manager    | |   PCAP Parser     |
   | Balancer  | | Tracker   | +-------------------+ +-------------------+
   +-----------+ +-----------+         |                    |
       \      |      /            |                    |
        \     |     /             |                    |
         \    |    /              |                    |
          v   v   v               v                    v
       +-------------------+   +-------------------+ +-------------------+
       |   Packet Filter   |   |   Output File     | |   Reports/Stats   |
       +-------------------+   +-------------------+ +-------------------+
```

## Files & Folders

- `src/main/java/com/harshit/deeppacketinspection/`
  - `DeepPacketInspectionApplication.java` (Spring Boot main class)
  - Controllers: REST API endpoints
  - Services: DPI engine logic
  - RuleManager: Rule storage and logic
- `src/main/resources/`
  - `application.properties` (Spring config)
- `Packet_analyzer-main/`
  - C++ DPI engine (not required for Java-only usage)
  - `test_dpi.pcap` (sample PCAP file)
- `pom.xml` (Maven dependencies)

## How to Run

1. **Build the Project**
   ```sh
   ./mvnw clean package -DskipTests
   ```
2. **Start the Server**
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
