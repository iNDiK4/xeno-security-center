"""Asset governance, groups, tags and non-destructive merge workflow."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision="20260815_16"; down_revision="20260815_15"; branch_labels=None; depends_on=None

def upgrade():
    op.add_column("assets",sa.Column("department",sa.String(255)))
    op.add_column("assets",sa.Column("location",sa.String(255)))
    op.add_column("assets",sa.Column("managed",sa.Boolean()))
    op.add_column("assets",sa.Column("notes",sa.Text()))
    op.add_column("assets",sa.Column("last_successful_scan",sa.DateTime()))
    op.add_column("assets",sa.Column("last_observation_at",sa.DateTime()))
    op.add_column("assets",sa.Column("merged_into_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="SET NULL")))
    op.add_column("assets",sa.Column("archived_at",sa.DateTime()))
    op.add_column("assets",sa.Column("archived_by",sa.String(150)))
    op.create_index("ix_assets_merged_into_id","assets",["merged_into_id"])
    op.create_table("asset_tags",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(100),nullable=False,unique=True),sa.Column("color",sa.String(20),server_default="slate",nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_table("asset_tag_assignments",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=False),sa.Column("tag_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("asset_tags.id",ondelete="CASCADE"),nullable=False),sa.Column("assigned_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.UniqueConstraint("asset_id","tag_id",name="uq_asset_tag_assignment"))
    op.create_index("ix_asset_tag_assignments_asset_id","asset_tag_assignments",["asset_id"]);op.create_index("ix_asset_tag_assignments_tag_id","asset_tag_assignments",["tag_id"])
    op.create_table("asset_groups",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(150),nullable=False,unique=True),sa.Column("description",sa.Text()),sa.Column("group_type",sa.String(20),server_default="static",nullable=False),sa.Column("rules",postgresql.JSON()),sa.Column("created_by",sa.String(150),nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_table("asset_group_memberships",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("group_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("asset_groups.id",ondelete="CASCADE"),nullable=False),sa.Column("asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=False),sa.Column("added_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.UniqueConstraint("group_id","asset_id",name="uq_asset_group_membership"))
    op.create_index("ix_asset_group_memberships_group_id","asset_group_memberships",["group_id"]);op.create_index("ix_asset_group_memberships_asset_id","asset_group_memberships",["asset_id"])
    op.create_table("saved_asset_queries",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(150),nullable=False),sa.Column("owner",sa.String(150),nullable=False),sa.Column("filters",postgresql.JSON(),server_default=sa.text("'{}'::json"),nullable=False),sa.Column("shared",sa.Boolean(),server_default=sa.false(),nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_index("ix_saved_asset_queries_owner","saved_asset_queries",["owner"])
    op.create_table("asset_merge_suggestions",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("source_asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=False),sa.Column("target_asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=False),sa.Column("confidence",sa.Float(),nullable=False),sa.Column("reasons",postgresql.JSON(),server_default=sa.text("'[]'::json"),nullable=False),sa.Column("status",sa.String(20),server_default="pending",nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("resolved_at",sa.DateTime()),sa.Column("resolved_by",sa.String(150)),sa.UniqueConstraint("source_asset_id","target_asset_id","status",name="uq_asset_merge_suggestion_state"))
    for column in ("source_asset_id","target_asset_id","status"):op.create_index(f"ix_asset_merge_suggestions_{column}","asset_merge_suggestions",[column])
    op.execute("UPDATE assets SET last_observation_at=last_seen, last_successful_scan=last_inventory_at WHERE last_observation_at IS NULL")

def downgrade():
    op.drop_table("asset_merge_suggestions");op.drop_table("saved_asset_queries");op.drop_table("asset_group_memberships");op.drop_table("asset_groups");op.drop_table("asset_tag_assignments");op.drop_table("asset_tags")
    op.drop_index("ix_assets_merged_into_id",table_name="assets")
    for column in ("archived_by","archived_at","merged_into_id","last_observation_at","last_successful_scan","notes","managed","location","department"):op.drop_column("assets",column)
