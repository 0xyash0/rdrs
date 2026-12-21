from datetime import datetime
from pathlib import Path
from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DB_PATH = Path("data/rdrs.db")
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

engine = create_engine(f"sqlite:///{DB_PATH}", echo=False, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class EventRecord(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String, nullable=False)
    path = Column(String, nullable=False)
    dest_path = Column(String, nullable=True)
    extension = Column(String, nullable=True)
    entropy = Column(Float, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)


class ProcessRecord(Base):
    __tablename__ = "processes"
    id = Column(Integer, primary_key=True, index=True)
    pid = Column(Integer, nullable=False)
    name = Column(String, nullable=False)
    cpu_percent = Column(Float, default=0.0)
    memory_mb = Column(Float, default=0.0)
    write_bytes = Column(Integer, default=0)
    exe = Column(String, nullable=True)
    parent_name = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)


class ScoreRecord(Base):
    __tablename__ = "scores"
    id = Column(Integer, primary_key=True, index=True)
    score = Column(Integer, nullable=False)
    level = Column(String, nullable=False)
    reasons = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)


class AlertRecord(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    level = Column(String, nullable=False)
    score = Column(Integer, nullable=False)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)


class IncidentRecord(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    score = Column(Integer, nullable=False)
    level = Column(String, nullable=False)
    suspect_process = Column(String, nullable=True)
    affected_files = Column(Text, nullable=True)
    quarantine_dir = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)


def init_db() -> None:
    """Create all database tables if they do not already exist."""
    Base.metadata.create_all(bind=engine)