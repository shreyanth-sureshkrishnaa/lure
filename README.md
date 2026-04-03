# Lure — Multi-Vector Honeypot Suite

Lure is a modular, containerised honeypot platform that captures attacker activity across SSH and HTTP vectors and aggregates all telemetry into a unified analytics dashboard.

All three containers share a single named Docker volume (`logs`). The dashboard reads the log file directly — no message queue, no database.

## Deception Strategy

Lure operates two independent lure surfaces that together build a richer attacker profile than either sensor could alone.

**SSH Sensor (port 2222)**
The SSH honeypot accepts every credential pair presented to it and simulates a minimal interactive shell. Attackers who authenticate are dropped into a fake prompt where every command they type — `ls`, `cat /etc/passwd`, `wget` — is captured verbatim. This catches automated credential stuffers as well as human operators who explore the environment after gaining access.

**Web Sensor (port 8080)**
The Flask application presents a convincing internal employee portal ("AcmeCorp Employee Portal"). The `/login` endpoint captures all submitted credentials without indicating success or failure. The `/admin` path acts as a canary: any access to it — whether direct navigation or directory enumeration — is an immediate indicator of targeted reconnaissance and is logged with the full request path.

**Cross-Vector Correlation**
When the same source IP appears in both SSH and HTTP logs, Lure enables multi-dimensional attacker profiling:

| Signal | Inference |
|--------|-----------|
| Credential reuse | Did the attacker try the same password on SSH and the web form? |
| Timing | Was SSH brute-forcing followed immediately by web enumeration? |
| Behaviour | Automated tools leave no shell commands; human operators do. |
| Intent | Shell commands reveal what data the attacker sought after access. |

---

## Project Structure

```
Lure/
├── ssh-sensor/
│   ├── ssh_sensor.py       Twisted/Conch SSH trap, port 2222
│   ├── requirements.txt
│   └── Dockerfile
├── web-sensor/
│   ├── app.py              Flask fake portal, port 8080
│   ├── requirements.txt
│   ├── templates/
│   │   ├── login.html
│   │   └── admin.html
│   └── Dockerfile
├── dashboard/
│   ├── app.py              Flask analytics API + UI, port 8501
│   ├── requirements.txt
│   ├── templates/
│   │   ├── index.html
│   │   └── stats/
│   │       ├── ssh.html    SSH deep-dive analytics
│   │       └── http.html   Web deep-dive analytics
│   └── Dockerfile
├── docker-compose.yml
├── pwn_test.sh             Attack simulation (curl + sshpass)
└── README.md
```

---

## Requirements

- Docker >= 24
- Docker Compose >= 2.20
- `curl` and `sshpass` (simulation script only)

---

## Quick Start

**1. Build and start the stack**

```bash
docker compose up --build -d
```

> [!IMPORTANT]
> Always use the `--build` flag after modifying templates or application logic to ensure the changes are reflected in the containers.

**2. Verify services**

| Service    | Endpoint                          |
|------------|-----------------------------------|
| SSH Trap   | `ssh root@localhost -p 2222`      |
| Web Portal | http://localhost:8080/login       |
| Dashboard  | http://localhost:8501             |

**3. Run the simulation**

```bash
chmod +x pwn_test.sh
bash pwn_test.sh
```

**4. Open the dashboard**

Navigate to `http://localhost:8501`. The dashboard polls `/api/data` every five seconds and updates without a page reload.

---

## Log Schema

Events are written as JSON Lines to `/app/logs/unified_log.json`:

```json
{
  "timestamp": "2024-06-01T12:00:00Z",
  "service":   "SSH",
  "ip":        "192.168.1.50",
  "username":  "root",
  "password":  "password123",
  "command":   "cat /etc/shadow"
}
```

The `service` field is either `"SSH"` or `"HTTP"`.

---

## Stopping

```bash
docker compose down
```

The `logs` volume persists after shutdown. To delete collected data as well:

```bash
docker compose down -v
```

---

## Legal Notice

Deploy Lure only on networks and systems you own or have been given explicit written authorisation to monitor. Capturing credentials from uninformed third parties may be unlawful in your jurisdiction.
