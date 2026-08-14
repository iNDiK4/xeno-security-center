"""XENO v1.2 schedules and finding lifecycle"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260814_01";down_revision="20260813_00";branch_labels=None;depends_on=None
def upgrade():
    op.execute("DO $$ BEGIN CREATE TYPE finding_status_enum AS ENUM ('new','confirmed','in_progress','accepted','resolved','verified'); EXCEPTION WHEN duplicate_object THEN NULL; END $$;")
    op.add_column('findings',sa.Column('fingerprint',sa.String(64),nullable=True))
    op.add_column('findings',sa.Column('status',postgresql.ENUM(name='finding_status_enum',create_type=False),server_default='new',nullable=False))
    op.add_column('findings',sa.Column('assignee',sa.String(255),nullable=True))
    op.add_column('findings',sa.Column('due_at',sa.DateTime(),nullable=True))
    op.add_column('findings',sa.Column('resolution_note',sa.Text(),nullable=True))
    op.add_column('findings',sa.Column('first_seen',sa.DateTime(),server_default=sa.text('now()'),nullable=False))
    op.add_column('findings',sa.Column('last_seen',sa.DateTime(),server_default=sa.text('now()'),nullable=False))
    op.add_column('findings',sa.Column('occurrence_count',sa.Integer(),server_default='1',nullable=False))
    op.add_column('findings',sa.Column('updated_at',sa.DateTime(),server_default=sa.text('now()'),nullable=False))
    op.create_index('ix_findings_fingerprint','findings',['fingerprint'])
    op.create_table('scan_schedules',sa.Column('id',postgresql.UUID(as_uuid=True),primary_key=True),sa.Column('name',sa.String(255),nullable=False),sa.Column('target',sa.String(255),nullable=False),sa.Column('scan_type',postgresql.ENUM(name='scan_type_enum',create_type=False),nullable=False),sa.Column('interval_minutes',sa.Integer(),server_default='360',nullable=False),sa.Column('enabled',sa.Boolean(),server_default=sa.true(),nullable=False),sa.Column('config',postgresql.JSON(),nullable=True),sa.Column('last_run_at',sa.DateTime(),nullable=True),sa.Column('next_run_at',sa.DateTime(),nullable=False),sa.Column('created_at',sa.DateTime(),server_default=sa.text('now()'),nullable=False))
def downgrade():
    op.drop_table('scan_schedules');op.drop_index('ix_findings_fingerprint',table_name='findings')
    for c in ['updated_at','occurrence_count','last_seen','first_seen','resolution_note','due_at','assignee','status','fingerprint']:op.drop_column('findings',c)
    op.execute('DROP TYPE IF EXISTS finding_status_enum')
