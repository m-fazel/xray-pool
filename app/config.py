import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'on'}


def bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def bounded_float(name: str, default: float, minimum: float, maximum: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


class Settings:
    host = os.getenv("HOST", "127.0.0.1")
    port = bounded_int("PORT", 8787, 1, 65535)
    xray_bin = os.getenv("XRAY_BIN", "/usr/local/bin/xray")
    data_dir = Path(os.getenv("DATA_DIR", "./data")).resolve()

    # Separate credentials; retain the old ADMIN_TOKEN as a subscription fallback.
    token = os.getenv("ADMIN_TOKEN", "change-me")
    subscription_token = os.getenv("SUBSCRIPTION_TOKEN") or token

    # Hard conservative minimums override aggressive values in older .env files.
    refresh = bounded_int("SOURCE_REFRESH_SECONDS", 3600, 3600, 86400)
    pause = bounded_int("SCAN_INTERVAL_SECONDS", 30, 30, 3600)
    between = bounded_float("SCAN_BETWEEN_SECONDS", 2.0, 2.0, 10.0)

    # Never run multiple Xray probes concurrently on a shared 1-vCPU VPS.
    concurrency = 1
    batch_size = 1

    recheck = bounded_int("NODE_RECHECK_SECONDS", 86400, 86400, 604800)
    failure_retry = 900
    failure_cooldown = 86400
    timeout = bounded_int("CONNECT_TIMEOUT_SECONDS", 8, 8, 10)
    source_timeout = bounded_int("SOURCE_TIMEOUT_SECONDS", 15, 5, 30)
    max_source_bytes = bounded_int("MAX_SOURCE_BYTES", 2000000, 64000, 5000000)
    max_sources = bounded_int("MAX_SOURCES", 40, 1, 100)
    max_nodes = bounded_int("MAX_NODES", 2000, 100, 10000)
    max_nodes_per_source = bounded_int("MAX_NODES_PER_SOURCE", 500, 50, 2000)

    subscription_max_age = bounded_int("SUBSCRIPTION_MAX_AGE_SECONDS", 86400, 300, 604800)
    subscription_max_nodes = bounded_int("SUBSCRIPTION_MAX_NODES", 2000, 50, 10000)

    # Both flags must be enabled; old .env files cannot silently turn speed tests on.
    speed_enabled = (
        env_bool("ENABLE_SPEED_TEST", False)
        and env_bool("ALLOW_SPEED_TESTS", False)
    )
    speed_refresh = bounded_int("SPEED_TEST_INTERVAL_SECONDS", 86400, 3600, 604800)
    speed_initial_delay = bounded_int("SPEED_TEST_INITIAL_DELAY_SECONDS", 600, 60, 86400)
    speed_seconds = bounded_int("SPEED_TEST_SECONDS", 2, 1, 3)
    speed_max_bytes = bounded_int("SPEED_TEST_MAX_BYTES", 300000, 100000, 500000)
    speed_url = os.getenv(
        "SPEED_TEST_URL", "https://speed.cloudflare.com/__down?bytes=300000"
    )

    ip_url = os.getenv("IP_CHECK_URL", "https://api.ipify.org")
    geo_url = os.getenv("GEOIP_URL", "https://ipwho.is/{ip}")


S = Settings()
S.data_dir.mkdir(parents=True, exist_ok=True)
