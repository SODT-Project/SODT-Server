# SODT-Server

SODT-Server is the meeting point for clients using the SODT protocol. A client connects to the server so it can find other clients. The server then relays sent packets between the two clients.

Since the messages between the clients are E2E-encrypted, the server can't read the content of the messages. Furthermore, the server does not store, inspect, or retain sent data. Data is relayed only as long as the clients are connected.

## How It Works

1. Clients connect to the server and authenticate its identity.
2. The server helps the clients find each other by sending a `ClientList` packet.
3. Encrypted packets are relayed between the clients.
4. Clients can disconnect when they are finished. Otherwise, the server automatically disconnects clients that stop sending periodic pings.

## Features

- Supports connections and disconnections of SODT clients.
- The server uses ECDSA to prove its authenticity to connecting clients.
- The connection between the server and a client is encrypted with AES-GCM.
- Removes inactive clients that do not send periodic pings.

## Run with Docker Compose

Make sure [Docker](https://docs.docker.com/get-docker/) and Docker Compose are installed.

The server's ECDSA certificates are stored in the `sodt-certificates` Docker volume, so they persist across container restarts.

**Example `compose.yaml` file:**
```yaml
services:
  sodt-server:
    image: ghcr.io/sodt-project/sodt-server:latest
    ports:
      - "45645:45645"
    volumes:
      - sodt-certificates:/app/certs
    restart: unless-stopped

volumes:
  sodt-certificates:
```

You can also run it from the repository root:
```bash
cd SODT-Server
docker compose up -d --build
```

The server listens on TCP port `45645`. To view its logs:

```bash
docker compose logs -f
```

To stop the server:

```bash
docker compose down
```
