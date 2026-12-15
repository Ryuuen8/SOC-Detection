# Isolated SIEM telemetry lab

This compose project is separate from the SIEM compose file. By default it starts loopback-only static demo pages and a one-shot synthetic telemetry generator. Optional profiles add the Vector shipper and OWASP Juice Shop, an intentionally vulnerable training app published through a temporary Cloudflare Quick Tunnel. Juice Shop includes challenges across the OWASP Top Ten, including SQL injection and authentication flaws.

Only Vector joins the existing SIEM Docker network. The vulnerable app has no host ports, secrets, writable host mounts, or SIEM network access. Nginx proxies its dedicated port 8083, and the tunnel publishes only that vhost. The generator stays on the internal `siem-victim-net`; Nginx also joins a separate bridge solely so Docker can publish the static demo pages at `127.0.0.1:8081` and `:8082`.

## Start and stop

Use an enrolled ingest API key from the SIEM. The app accepts that key in the `X-API-Key` header.

```sh
docker compose -f lab/docker-compose.lab.yml up -d --build
docker compose -f lab/docker-compose.lab.yml ps
```

Open the static pages at [http://127.0.0.1:8081/](http://127.0.0.1:8081/) (DVWA telemetry demo) and [http://127.0.0.1:8082/](http://127.0.0.1:8082/) (Juice Shop telemetry demo). The health check is at [http://127.0.0.1:8081/health](http://127.0.0.1:8081/health). These static pages only demonstrate access logging.

## OWASP Juice Shop and Cloudflare tunnel

The optional `vulnerable-web` service runs OWASP Juice Shop. Its built-in accounts and login flow are available for authentication testing. The public tunnel has a separate HTTP Basic Auth password gate, so only people with the lab tunnel credentials can reach Juice Shop. Credentials are stored locally in `.env` as `LAB_TUNNEL_USER` and `LAB_TUNNEL_PASSWORD`; the hashed verifier is in ignored `lab/secrets/tunnel.htpasswd`.

```sh
docker compose -f lab/docker-compose.lab.yml up -d --build vulnerable-web lab-nginx-proxy
docker compose -f lab/docker-compose.lab.yml --profile tunnel up -d cloudflared
docker compose -f lab/docker-compose.lab.yml --profile tunnel logs -f cloudflared
```

Open the `https://….trycloudflare.com` URL printed in the tunnel logs and enter the tunnel credentials when prompted. Juice Shop's storefront and login page are available at `/` and `/#/login`. See the [official Juice Shop guide](https://help.owasp-juice.shop/) for challenge walkthroughs. Quick Tunnel URLs are temporary and change when the tunnel is recreated. Stop public access with `docker compose -f lab/docker-compose.lab.yml --profile tunnel stop cloudflared`.

To send Juice Shop gateway access events to this SIEM, make sure `.env` contains an enrolled key as `SIEM_API_KEY`, then start the optional shipper:

```sh
docker compose --env-file .env -f lab/docker-compose.lab.yml --profile ship up -d lab-vector-shipper
docker compose --env-file .env -f lab/docker-compose.lab.yml logs -f lab-vector-shipper
```

The shipper reads only `juice-shop-access.log` and posts request metadata to `http://app:8000/api/v1/ingest` with `X-API-Key`. It does not forward the static demo pages or synthetic Linux replay files. The SIEM records method, path, status, and user agent; request bodies and passwords are not captured. If the SIEM uses a different Docker network name, set `SIEM_DOCKER_NETWORK` before starting the shipper.

The replay generator runs once after startup and writes events to named volumes. Vector tails those files and submits JSON batches. Its inert fixtures exercise Rules 1001, 1004, 2003, 2004, 4001–4005, 5001, 5004, 6001, 6002, 6004, and 9001. The test runs the same generated files through the SIEM decoder and rule engine.

To stop the lab and remove its named log volumes:

```sh
docker compose -f lab/docker-compose.lab.yml down -v
```

## What the replay covers

- Twenty five distinct Nginx 404 paths, sensitive endpoint probes, and representative injection-shaped URIs for web decoder and rule coverage.
- Representative SSH failure and success lines in the normal syslog format.
- Structured process and file-event records for execution, discovery, and upload detection coverage.
- Command-line indicators are stored as inert event data only; the generator does not execute commands or create uploaded files.

Run the telemetry pipeline tests from the SIEM app container with `docker compose exec app pytest tests/test_lab_telemetry_pipeline.py`.

This lab is intended for isolated, authorized training. Do not use real credentials or personal data. The gateway access log collector sends request metadata and URL paths to the SIEM; it does not capture request bodies or passwords.
