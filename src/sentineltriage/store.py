"""SQLite storage for runs, incidents and analyst feedback.

Each `triage run` stores one run: its numbers and the incidents with their groups. The web app
shows the latest run. Feedback (true / false positive) is kept per rule, across runs, and fed
back into scoring the next time (see scoring.py, factor "feedback").
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from .pipeline import Result


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Run(Base):
    __tablename__ = "runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    label: Mapped[str] = mapped_column(String(200), default="")
    alerts_in: Mapped[int] = mapped_column(Integer)
    alerts_kept: Mapped[int] = mapped_column(Integer)
    suppressed: Mapped[dict] = mapped_column(JSON, default=dict)
    incident_count: Mapped[int] = mapped_column(Integer)
    by_priority: Mapped[dict] = mapped_column(JSON, default=dict)
    hubs: Mapped[list] = mapped_column(JSON, default=list)
    noisy_rules: Mapped[list] = mapped_column(JSON, default=list)
    evaluation: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    incidents: Mapped[list[IncidentRow]] = relationship(back_populates="run", cascade="all, delete-orphan")


class IncidentRow(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("runs.id"), index=True)
    rank: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    score: Mapped[int] = mapped_column(Integer, index=True)
    priority: Mapped[str] = mapped_column(String(2), index=True)
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    alert_count: Mapped[int] = mapped_column(Integer)
    sources: Mapped[list] = mapped_column(JSON)
    stages: Mapped[list] = mapped_column(JSON)
    entities: Mapped[list] = mapped_column(JSON)
    factors: Mapped[list] = mapped_column(JSON)
    rule_keys: Mapped[list] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(12), default="open")  # open | acknowledged | resolved
    verdict: Mapped[str | None] = mapped_column(String(2), nullable=True)  # tp | fp
    note: Mapped[str] = mapped_column(Text, default="")

    run: Mapped[Run] = relationship(back_populates="incidents")
    groups: Mapped[list[GroupRow]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="GroupRow.start")


class GroupRow(Base):
    __tablename__ = "groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    source: Mapped[str] = mapped_column(String(40))
    rule_id: Mapped[str] = mapped_column(String(80))
    name: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(30))
    severity: Mapped[int] = mapped_column(Integer)
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(Integer)
    compromise: Mapped[bool] = mapped_column(Boolean, default=False)
    entities: Mapped[list] = mapped_column(JSON)
    sample: Mapped[dict] = mapped_column(JSON, default=dict)

    incident: Mapped[IncidentRow] = relationship(back_populates="groups")


class FeedbackRow(Base):
    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    rule_key: Mapped[str] = mapped_column(String(140), index=True)
    verdict: Mapped[str] = mapped_column(String(2))
    incident_title: Mapped[str] = mapped_column(String(300), default="")


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.engine = create_engine(f"sqlite:///{self.path}", future=True)
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(self.engine, expire_on_commit=False)

    # --- writing -------------------------------------------------------------
    def save_run(self, result: Result, label: str = "", evaluation: dict | None = None) -> int:
        with self.session() as db:
            run = Run(
                label=label,
                alerts_in=result.alerts_in,
                alerts_kept=result.alerts_kept,
                suppressed=dict(result.suppressed),
                incident_count=len(result.incidents),
                by_priority=dict(result.by_priority()),
                hubs=sorted(result.hubs),
                noisy_rules=sorted(result.noisy_rules),
                evaluation=evaluation,
            )
            for incident in result.incidents:
                row = IncidentRow(
                    rank=incident.id, title=incident.title, score=incident.score, priority=incident.priority,
                    start=incident.start, end=incident.end, alert_count=incident.alert_count,
                    sources=incident.sources, stages=incident.stages,
                    entities=sorted({(e.kind, e.value) for e in incident.entities}),
                    factors=[{"code": f.code, "points": f.points, "detail": f.detail} for f in incident.factors],
                    rule_keys=incident.rule_keys,
                )
                for group in incident.groups:
                    first = group.first
                    row.groups.append(GroupRow(
                        source=first.source, rule_id=first.rule_id, name=first.name, category=first.category.value,
                        severity=int(group.severity), start=group.start, end=group.end, count=group.count,
                        compromise=group.compromise,
                        entities=sorted({(e.kind, e.value, e.role) for e in group.entities}),
                        sample={"origin_ids": [o for a in group.alerts for o in a.origin_ids][:10], "raw": first.raw},
                    ))
                run.incidents.append(row)
            db.add(run)
            db.commit()
            return run.id

    def set_status(self, incident_id: int, status: str | None = None, verdict: str | None = None,
                   note: str | None = None) -> IncidentRow | None:
        with self.session() as db:
            row = db.get(IncidentRow, incident_id)
            if row is None:
                return None
            if status:
                row.status = status
            if note is not None:
                row.note = note[:5000]
            if verdict and verdict != row.verdict:
                row.verdict = verdict
                for key in row.rule_keys:
                    db.add(FeedbackRow(rule_key=key, verdict=verdict, incident_title=row.title))
            db.commit()
            return row

    # --- reading ---------------------------------------------------------------
    def latest_run(self) -> Run | None:
        with self.session() as db:
            return db.scalar(select(Run).order_by(Run.id.desc()).limit(1))

    def run(self, run_id: int) -> Run | None:
        with self.session() as db:
            return db.get(Run, run_id)

    def runs(self) -> list[Run]:
        with self.session() as db:
            return list(db.scalars(select(Run).order_by(Run.id.desc())))

    def incidents(self, run_id: int, priority: str | None = None, status: str | None = None,
                  search: str | None = None, limit: int = 200, offset: int = 0) -> tuple[list[IncidentRow], int]:
        with self.session() as db:
            query = select(IncidentRow).where(IncidentRow.run_id == run_id)
            if priority:
                query = query.where(IncidentRow.priority == priority)
            if status:
                query = query.where(IncidentRow.status == status)
            if search:
                query = query.where(IncidentRow.title.ilike(f"%{search}%"))
            total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
            rows = db.scalars(query.order_by(IncidentRow.rank).limit(limit).offset(offset)).all()
            return list(rows), total

    def incident(self, incident_id: int) -> IncidentRow | None:
        with self.session() as db:
            row = db.get(IncidentRow, incident_id)
            if row is not None:
                _ = row.groups  # load before the session closes
            return row

    def feedback(self) -> dict[str, Counter]:
        with self.session() as db:
            counts: dict[str, Counter] = {}
            for key, verdict, n in db.execute(
                select(FeedbackRow.rule_key, FeedbackRow.verdict, func.count()).group_by(
                    FeedbackRow.rule_key, FeedbackRow.verdict)
            ):
                counts.setdefault(key, Counter())[verdict] = n
            return counts
