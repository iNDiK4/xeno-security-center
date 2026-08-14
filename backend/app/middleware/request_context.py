import contextvars
import json
import logging
import re
import time
import uuid
from datetime import datetime,timezone
from starlette.middleware.base import BaseHTTPMiddleware

request_id_var=contextvars.ContextVar("request_id",default="-")
VALID=re.compile(r"^[A-Za-z0-9._-]{8,80}$")

class JsonFormatter(logging.Formatter):
    def format(self,record):
        item={"timestamp":datetime.now(timezone.utc).isoformat(),"level":record.levelname.lower(),"logger":record.name,"message":record.getMessage(),"request_id":request_id_var.get()}
        if record.exc_info:item["exception"]=self.formatException(record.exc_info)
        return json.dumps(item,ensure_ascii=False)

def configure_logging():
    root=logging.getLogger();handler=logging.StreamHandler();handler.setFormatter(JsonFormatter());root.handlers=[handler];root.setLevel(logging.INFO)

class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self,request,call_next):
        supplied=request.headers.get("x-request-id","");request_id=supplied if VALID.fullmatch(supplied) else uuid.uuid4().hex
        request.state.request_id=request_id
        token=request_id_var.set(request_id);started=time.perf_counter()
        try:
            response=await call_next(request);response.headers["X-Request-ID"]=request_id
            logging.getLogger("xeno.http").info("%s %s status=%s duration_ms=%.1f",request.method,request.url.path,response.status_code,(time.perf_counter()-started)*1000)
            return response
        finally:request_id_var.reset(token)
