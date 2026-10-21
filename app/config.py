import os
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
class Settings:
    host=os.getenv('HOST','127.0.0.1')
    port=int(os.getenv('PORT','8787'))
    xray_bin=os.getenv('XRAY_BIN','/usr/local/bin/xray')
    data_dir=Path(os.getenv('DATA_DIR','./data')).resolve()
    token=os.getenv('ADMIN_TOKEN','change-me')
    refresh=max(60,int(os.getenv('SOURCE_REFRESH_SECONDS','900')))
    pause=max(1,int(os.getenv('SCAN_INTERVAL_SECONDS','10')))
    between=max(1,int(os.getenv('SCAN_BETWEEN_SECONDS','1')))
    concurrency=max(1,min(8,int(os.getenv('MAX_CONCURRENT_TESTS','3'))))
    timeout=max(3,int(os.getenv('CONNECT_TIMEOUT_SECONDS','12')))
    speed_seconds=max(2,int(os.getenv('SPEED_TEST_SECONDS','6')))
    speed_url=os.getenv('SPEED_TEST_URL','https://speed.cloudflare.com/__down?bytes=5000000')
    ip_url=os.getenv('IP_CHECK_URL','https://api.ipify.org')
    geo_url=os.getenv('GEOIP_URL','https://ip-api.com/json/{ip}')
S=Settings()
S.data_dir.mkdir(parents=True,exist_ok=True)
