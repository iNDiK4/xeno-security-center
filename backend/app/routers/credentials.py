import asyncio, uuid
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.credential import Credential
from app.models.asset import Asset
from app.services.secret_store import encrypt_secret, decrypt_secret

router=APIRouter(prefix="/api/credentials",tags=["Доверенный доступ"])
ALLOWED_KINDS={"ssh_password","ssh_key","winrm_password","snmp_v2"}
class CredentialCreate(BaseModel):
    asset_id:uuid.UUID;name:str=Field(min_length=2,max_length=255);kind:str
    username:str|None=None;secret:str=Field(min_length=1,max_length=20000)
    expected_host_key:str|None=Field(default=None,max_length=4000)
class CredentialView(BaseModel):
    id:uuid.UUID;asset_id:uuid.UUID|None;name:str;kind:str;username:str|None
    enabled:bool;last_test_at:datetime|None;last_test_status:str|None;created_at:datetime
    model_config={"from_attributes":True}

@router.get("",response_model=list[CredentialView])
async def list_credentials(db:AsyncSession=Depends(get_db)):
    return (await db.execute(select(Credential).order_by(Credential.created_at.desc()))).scalars().all()
@router.post("",response_model=CredentialView,status_code=201)
async def create_credential(body:CredentialCreate,db:AsyncSession=Depends(get_db)):
    if body.kind not in ALLOWED_KINDS:raise HTTPException(400,"Неподдерживаемый тип доступа")
    asset=(await db.execute(select(Asset).where(Asset.id==body.asset_id))).scalar_one_or_none()
    if not asset:raise HTTPException(404,"Актив не найден")
    if body.kind.startswith("ssh_") and not body.expected_host_key:
        raise HTTPException(400,"Сначала получите и подтвердите ключ SSH-сервера")
    try:cipher=encrypt_secret(body.secret)
    except RuntimeError as exc:raise HTTPException(503,str(exc))
    row=Credential(asset_id=body.asset_id,name=body.name,kind=body.kind,username=body.username,secret_ciphertext=cipher,expected_host_key=body.expected_host_key)
    db.add(row);asset.credential_status="configured";await db.commit();await db.refresh(row);return row
@router.post("/{credential_id}/test")
async def test_credential(credential_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(Credential).where(Credential.id==credential_id))).scalar_one_or_none()
    if not row:raise HTTPException(404,"Учётные данные не найдены")
    asset=(await db.execute(select(Asset).where(Asset.id==row.asset_id))).scalar_one()
    try:
        secret=decrypt_secret(row.secret_ciphertext)
        if row.kind.startswith("ssh_"):
            import asyncssh
            if not row.expected_host_key: raise HTTPException(400,"Ключ SSH-сервера не подтверждён")
            trusted_key=asyncssh.import_public_key(row.expected_host_key)
            options={"host":asset.ip_address,"username":row.username,"known_hosts":([trusted_key],[],[]),"connect_timeout":8}
            if row.kind=="ssh_key":options["client_keys"]=[asyncssh.import_private_key(secret)]
            else:options["password"]=secret
            async with asyncssh.connect(**options) as conn:
                result=await asyncio.wait_for(conn.run("uname -s; hostname",check=False),10)
                ok=result.exit_status==0;detail=result.stdout.strip()[:300]
        elif row.kind=="winrm_password":
            import winrm
            session=winrm.Session(f"http://{asset.ip_address}:5985/wsman",auth=(row.username,secret),transport="ntlm")
            result=await asyncio.wait_for(asyncio.to_thread(session.run_cmd,"hostname"),15)
            ok=result.status_code==0;detail=result.std_out.decode(errors="replace").strip()[:300]
        else:
            raise HTTPException(400,"Тест SNMP выполняется модулем инвентаризации")
        row.last_test_status="success" if ok else "failed";row.last_test_at=datetime.utcnow();await db.commit()
        return {"success":ok,"detail":detail,"tested_at":row.last_test_at}
    except HTTPException:raise
    except Exception as exc:
        row.last_test_status="failed";row.last_test_at=datetime.utcnow();await db.commit()
        return {"success":False,"detail":str(exc)[:300],"tested_at":row.last_test_at}

@router.get("/assets/{asset_id}/ssh-host-key")
async def ssh_host_key(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    try:
        import asyncssh
        async with asyncssh.connect(asset.ip_address,username="invalid-xeno-probe",known_hosts=None,connect_timeout=8) as conn:
            key=conn.get_server_host_key()
    except asyncssh.PermissionDenied as exc:
        key=exc.key if hasattr(exc,"key") else None
        if key is None: raise HTTPException(502,"Сервер не предоставил ключ до аутентификации")
    except Exception as exc:
        # AsyncSSH normally exposes the key only after key exchange, even when auth fails.
        key=getattr(exc,"key",None)
        if key is None: raise HTTPException(502,f"Не удалось получить ключ SSH: {str(exc)[:180]}")
    return {"asset_id":str(asset.id),"ip":asset.ip_address,"fingerprint":key.get_fingerprint("sha256"),"public_key":key.export_public_key().decode().strip(),"confirmation_required":True}
@router.delete("/{credential_id}",status_code=204)
async def delete_credential(credential_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(Credential).where(Credential.id==credential_id))).scalar_one_or_none()
    if not row:raise HTTPException(404,"Учётные данные не найдены")
    await db.delete(row);await db.commit()
