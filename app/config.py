import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'on'}


class Settings:
    host = os.getenv('HOST', '127.0.0.1')
    port = int(os.getenv('PORT', '8787'))
    xray_bin = os.getenv('XRAY_BIN', '/usr/local/bin/xray')
    data_dir = Path(os.getenv('DATA_DIR', './data')).resolve()
    token = os.getenv('ADMIN_TOKEN', 'change-me')

    # Collection and scan scheduling. Keep the defaults conservative for a 1-vCPU VPS.
    refresh = max(60, int(os.getenv('SOURCE_REFRESH_SECONDS', '900')))
    pause = max(3, int(os.getenv('SCAN_INTERVAL_SECONDS', '10')))
    between = max(0.0, float(os.getenv('SCAN_BETWEEN_SECONDS', '1')))
    concurrency = max(1, min(4, int(os.getenv('MAX_CONCURRENT_TESTS', '1'))))
    batch_size = max(1, min(10, int(os.getenv('MAX_NODES_PER_CYCLE', '2'))))
    recheck = max(60, int(os.getenv('NODE_RECHECK_SECONDS', '300')))
    timeout = max(3, int(os.getenv('CONNECT_TIMEOUT_SECONDS', '10')))

    # Speed checks are expensive, so do them separately from basic availability checks.
    speed_enabled = env_bool('ENABLE_SPEED_TEST', True)
    speed_refresh = max(900, int(os.getenv('SPEED_TEST_INTERVAL_SECONDS', '3600')))
    speed_initial_delay = max(60, int(os.getenv('SPEED_TEST_INITIAL_DELAY_SECONDS', '120')))
    speed_seconds = max(1, int(os.getenv('SPEED_TEST_SECONDS', '3')))
    speed_max_bytes = max(100_000, int(os.getenv('SPEED_TEST_MAX_BYTES', '1000000')))
    speed_url = os.getenv('SPEED_TEST_URL', 'https://speed.cloudflare.com/__down?bytes=1000000')

    ip_url = os.getenv('IP_CHECK_URL', 'https://api.ipify.org')
    geo_url = os.getenv('GEOIP_URL', 'https://ip-api.com/json/{ip}')


S = Settings()
S.data_dir.mkdir(parents=True, exist_ok=True)
