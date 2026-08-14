"""Content-addressed, integrity-verifiable storage for scanner evidence."""
import hashlib
import os
from datetime import datetime,timedelta
from pathlib import Path
from app.config import settings
from app.models.scan import ScanArtifact

def persist_artifact(*,scan_id,run_id,engine:str,data:bytes,extension:str="txt",content_type:str="text/plain") -> ScanArtifact:
    digest=hashlib.sha256(data).hexdigest(); root=Path(settings.SCAN_ARTIFACT_DIR).resolve(); folder=(root/str(scan_id)).resolve()
    if root not in folder.parents: raise ValueError("Недопустимый путь артефакта")
    folder.mkdir(parents=True,exist_ok=True,mode=0o750)
    filename=f"{engine}-{run_id}.{extension.lstrip('.')}"; path=(folder/filename).resolve()
    if folder not in path.parents: raise ValueError("Недопустимое имя артефакта")
    temporary=path.with_suffix(path.suffix+".tmp")
    with open(temporary,"wb") as stream: stream.write(data); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary,path); os.chmod(path,0o640)
    return ScanArtifact(scan_id=scan_id,engine_run_id=run_id,engine=engine,filename=filename,
      content_type=content_type,storage_path=str(path),sha256=digest,size_bytes=len(data),
      expires_at=datetime.utcnow()+timedelta(days=settings.SCAN_ARTIFACT_RETENTION_DAYS))

def verified_artifact_path(row:ScanArtifact)->Path:
    root=Path(settings.SCAN_ARTIFACT_DIR).resolve(); path=Path(row.storage_path).resolve()
    if root not in path.parents or not path.is_file(): raise FileNotFoundError
    if hashlib.sha256(path.read_bytes()).hexdigest()!=row.sha256: raise ValueError("Нарушена целостность артефакта")
    return path

def remove_artifact_files(rows:list[ScanArtifact]):
    root=Path(settings.SCAN_ARTIFACT_DIR).resolve()
    for row in rows:
        path=Path(row.storage_path).resolve()
        if root in path.parents and path.is_file(): path.unlink()
