import uvicorn
from .config import S
if __name__ == '__main__': uvicorn.run('app.web:app',host=S.host,port=S.port)
