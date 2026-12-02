import os
from pathlib import Path

from dotenv import load_dotenv
from models.scans import Documents  # noqa: F401
from models.user import User  # noqa: F401
from sqlmodel import Session, SQLModel, create_engine
from supabase import Client, create_client

load_dotenv(Path(__file__).resolve().parents[1] / ".env")
load_dotenv()


engine = create_engine(os.environ.get("DATABASE_URL"))
# The worker relies on the checked-in migration and must never create or alter
# production tables implicitly. Preserve the existing API startup behavior.
if os.environ.get("SCAN_WORKER_PROCESS") != "1":
    SQLModel.metadata.create_all(engine)


def getSession():
    with Session(engine) as session:
        yield session


supabase: Client = create_client(
    os.environ.get("SUPABASE_URL"), os.environ.get("SUPABASE_KEY")
)
