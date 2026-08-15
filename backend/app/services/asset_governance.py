"""Safe rule evaluation and non-destructive asset governance operations."""
from datetime import datetime
from sqlalchemy import and_, or_, case, exists, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.asset import Asset, AssetGroupMembership, AssetIdentity, AssetMergeSuggestion, AssetRelationship
from app.models.finding import Finding

DIRECT_FIELDS = {
    "display_name": Asset.display_name, "hostname": Asset.hostname, "ip_address": Asset.ip_address,
    "os_guess": Asset.os_guess, "device_type": Asset.device_type, "environment": Asset.environment,
    "criticality": Asset.criticality, "owner": Asset.owner, "department": Asset.department,
    "location": Asset.location, "internet_exposed": Asset.internet_exposed, "managed": Asset.managed,
    "lifecycle_status": Asset.lifecycle_status,
}

def group_expression(rules: dict):
    clauses=[]
    for rule in rules.get("all", []):
        field,op,value=rule.get("field"),rule.get("op"),rule.get("value")
        if field == "finding.severity":
            clauses.append(exists(select(Finding.id).where(Finding.asset_id==Asset.id, Finding.severity.in_(value if isinstance(value,list) else [value]))))
            continue
        column=DIRECT_FIELDS.get(field)
        if column is None: raise ValueError(f"Неподдерживаемое поле правила: {field}")
        if field=="criticality" and op in {"gte","lte"}:
            rank=case((Asset.criticality=="low",1),(Asset.criticality=="medium",2),(Asset.criticality=="high",3),(Asset.criticality=="critical",4),else_=0)
            clauses.append(rank>=value if op=="gte" else rank<=value);continue
        if op=="eq": clauses.append(column==value)
        elif op=="in" and isinstance(value,list): clauses.append(column.in_(value))
        elif op=="contains" and isinstance(value,str): clauses.append(column.ilike(f"%{value}%"))
        elif op=="gte": clauses.append(column>=value)
        elif op=="lte": clauses.append(column<=value)
        elif op=="is": clauses.append(column.is_(value))
        else: raise ValueError(f"Неподдерживаемая операция правила: {op}")
    if not clauses: raise ValueError("Dynamic group должен содержать хотя бы одно правило")
    return and_(*clauses)

async def group_assets(db:AsyncSession,group,limit:int=500):
    if group.group_type=="dynamic":
        return (await db.execute(select(Asset).where(group_expression(group.rules or {}),Asset.archived_at.is_(None)).order_by(Asset.display_name,Asset.hostname).limit(limit))).scalars().all()
    return (await db.execute(select(Asset).join(AssetGroupMembership,AssetGroupMembership.asset_id==Asset.id).where(AssetGroupMembership.group_id==group.id).order_by(Asset.display_name,Asset.hostname).limit(limit))).scalars().all()

async def merge_assets(db:AsyncSession,source:Asset,target:Asset,actor:str):
    if source.id==target.id: raise ValueError("Нельзя объединить актив с самим собой")
    if source.merged_into_id: raise ValueError("Исходный актив уже объединён")
    identities=(await db.execute(select(AssetIdentity).where(AssetIdentity.asset_id==source.id))).scalars().all()
    for identity in identities: identity.asset_id=target.id
    source.merged_into_id=target.id;source.lifecycle_status="duplicate";source.archived_at=datetime.utcnow();source.archived_by=actor
    target.identity_confidence=max(target.identity_confidence,source.identity_confidence)
    db.add(AssetRelationship(source_asset_id=source.id,target_asset_id=target.id,relationship_type="merged_into",confidence=1.0,source="operator",metadata_json={"actor":actor,"non_destructive":True}))
    suggestions=(await db.execute(select(AssetMergeSuggestion).where(AssetMergeSuggestion.status=="pending",or_(AssetMergeSuggestion.source_asset_id.in_([source.id,target.id]),AssetMergeSuggestion.target_asset_id.in_([source.id,target.id]))))).scalars().all()
    for suggestion in suggestions:suggestion.status="accepted";suggestion.resolved_at=datetime.utcnow();suggestion.resolved_by=actor
