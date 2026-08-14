import uuid
from datetime import datetime
from fastapi import APIRouter,Depends,HTTPException,Request
from pydantic import BaseModel,Field
from sqlalchemy import case,func,select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.finding import Finding
from app.models.remediation_project import RemediationProject,RemediationProjectFinding

router=APIRouter(prefix="/api/remediation",tags=["Устранение"])
TERMINAL=("resolved","verified","fixed")
class ProjectCreate(BaseModel):
    name:str=Field(min_length=3,max_length=200);description:str=Field(default="",max_length=5000);owner:str=Field(min_length=2,max_length=150);due_at:datetime;finding_ids:list[uuid.UUID]=Field(default_factory=list,max_length=500)
class ProjectUpdate(BaseModel):
    name:str|None=Field(default=None,min_length=3,max_length=200);description:str|None=Field(default=None,max_length=5000);owner:str|None=Field(default=None,min_length=2,max_length=150);due_at:datetime|None=None;status:str|None=Field(default=None,pattern="^(active|paused|completed|cancelled)$")
class Membership(BaseModel):finding_ids:list[uuid.UUID]=Field(min_length=1,max_length=500)

async def project_view(db,row):
    counts=(await db.execute(select(func.count(RemediationProjectFinding.id),func.sum(case((Finding.status.in_(TERMINAL),1),else_=0))).select_from(RemediationProjectFinding).join(Finding).where(RemediationProjectFinding.project_id==row.id))).one()
    total=counts[0] or 0;fixed=int(counts[1] or 0)
    return {"id":row.id,"name":row.name,"description":row.description,"owner":row.owner,"status":row.status,"due_at":row.due_at,"created_by":row.created_by,"created_at":row.created_at,"updated_at":row.updated_at,"findings_total":total,"findings_fixed":fixed,"progress":round(fixed/total*100) if total else 0,"overdue":row.status=="active" and row.due_at<datetime.utcnow()}

@router.get("/projects")
async def list_projects(db:AsyncSession=Depends(get_db)):
    rows=(await db.scalars(select(RemediationProject).order_by(RemediationProject.created_at.desc()))).all();return [await project_view(db,x) for x in rows]
@router.post("/projects",status_code=201)
async def create_project(body:ProjectCreate,request:Request,db:AsyncSession=Depends(get_db)):
    if body.due_at<=datetime.utcnow():raise HTTPException(422,"Срок проекта должен быть в будущем")
    found=set((await db.scalars(select(Finding.id).where(Finding.id.in_(body.finding_ids)))).all()) if body.finding_ids else set()
    if len(found)!=len(set(body.finding_ids)):raise HTTPException(422,"Некоторые находки не существуют")
    row=RemediationProject(name=body.name,description=body.description,owner=body.owner,due_at=body.due_at,created_by=request.state.user.username);db.add(row);await db.flush()
    db.add_all([RemediationProjectFinding(project_id=row.id,finding_id=x) for x in found]);await db.commit();return await project_view(db,row)
@router.get("/projects/{project_id}")
async def get_project(project_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.get(RemediationProject,project_id)
    if not row:raise HTTPException(404,"Проект не найден")
    view=await project_view(db,row);items=(await db.execute(select(Finding).join(RemediationProjectFinding,RemediationProjectFinding.finding_id==Finding.id).where(RemediationProjectFinding.project_id==project_id).order_by(Finding.priority,Finding.due_at))).scalars().all();view["findings"]=[{"id":x.id,"title":x.title,"severity":x.severity.value,"priority":x.priority,"status":x.status.value,"assignee":x.assignee,"due_at":x.due_at} for x in items];return view
@router.patch("/projects/{project_id}")
async def update_project(project_id:uuid.UUID,body:ProjectUpdate,db:AsyncSession=Depends(get_db)):
    row=await db.get(RemediationProject,project_id)
    if not row:raise HTTPException(404,"Проект не найден")
    for k,v in body.model_dump(exclude_unset=True).items():setattr(row,k,v)
    row.updated_at=datetime.utcnow();await db.commit();return await project_view(db,row)
@router.post("/projects/{project_id}/findings")
async def add_findings(project_id:uuid.UUID,body:Membership,db:AsyncSession=Depends(get_db)):
    if not await db.get(RemediationProject,project_id):raise HTTPException(404,"Проект не найден")
    found=set((await db.scalars(select(Finding.id).where(Finding.id.in_(body.finding_ids)))).all())
    if len(found)!=len(set(body.finding_ids)):raise HTTPException(422,"Некоторые находки не существуют")
    existing=set((await db.scalars(select(RemediationProjectFinding.finding_id).where(RemediationProjectFinding.project_id==project_id,RemediationProjectFinding.finding_id.in_(found)))).all())
    db.add_all([RemediationProjectFinding(project_id=project_id,finding_id=x) for x in found-existing]);await db.commit();return {"added":len(found-existing)}
@router.delete("/projects/{project_id}/findings/{finding_id}",status_code=204)
async def remove_finding(project_id:uuid.UUID,finding_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.scalar(select(RemediationProjectFinding).where(RemediationProjectFinding.project_id==project_id,RemediationProjectFinding.finding_id==finding_id))
    if not row:raise HTTPException(404,"Находка не включена в проект")
    await db.delete(row);await db.commit()
