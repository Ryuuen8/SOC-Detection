# Isolated SIEM telemetry lab

This compose project is separate from the SIEM compose file. It starts loopback-only static demo pages, a one-shot synthetic telemetry generator, and an optional Vector shipper. The generator writes representative Nginx, SSH, process, and upload-event records; it does not run a vulnerable web application, SSH server, exploit tool, web shell, or shell callback.

Only Vector joins the existing SIEM Docker network. The generator stays on the internal `siem-victim-net`; Nginx also joins a separate bridge solely so Docker can publish its static health endpoint at `127.0.0.1:8081`. No vulnerable upstream app is attached.

## Start and stop

Use an enrolled ingest API key from the SIEM. The app accepts that key in the `X-API-Key` header.

```sh
docker compose -f lab/docker-compose.lab.yml up -d --build
docker compose -f lab/docker-compose.lab.yml ps
```

Open the static pages at [http://127.0.0.1:8081/](http://127.0.0.1:8081/) (DVWA telemetry demo) and [http://127.0.0.1:8082/](http://127.0.0.1:8082/) (Juice Shop telemetry demo). The health check is at [http://127.0.0.1:8081/health](http://127.0.0.1:8081/health). These pages only demonstrate local access logging; they are not the vulnerable applications.

To ship events, start the SIEM compose stack and set an enrolled ingest key. The shipper is in the `ship` profile so it won’t send unauthorized requests when no key is configured:

```sh
export SIEM_API_KEY='your-enrolled-ingest-key'
docker compose -f lab/docker-compose.lab.yml --profile ship up -d lab-vector-shipper
docker compose -f lab/docker-compose.lab.yml --profile ship logs -f lab-vector-shipper
```

Vector sends to `http://app:8000/api/v1/ingest` through the SIEM Docker network. If that project uses a different Compose network name, set `SIEM_DOCKER_NETWORK` before starting the shipper.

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

For real vulnerable applications, credential attacks, file uploads, or interactive shell testing, use an instructor-managed environment with its own scope and supervision. This bundle is designed to validate telemetry transport and detection behavior safely.
