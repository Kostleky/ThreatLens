from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
import os
from dotenv import load_dotenv
import time

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is required for API1")

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


# Initialize tables with retry logic (called after server startup)
def init_db():
    """Create all tables after the service starts."""
    max_retries = 5
    retry_delay = 2

    for attempt in range(max_retries):
        try:
            with engine.connect():
                print("Database connected successfully")
            Base.metadata.create_all(bind=engine)
            print("Database tables initialized")
            return
        except Exception as e:
            if attempt < max_retries - 1:
                print(f"Connection attempt {attempt + 1}/{max_retries} failed, retrying in {retry_delay}s...")
                time.sleep(retry_delay)
            else:
                print(f"Failed to connect after {max_retries} attempts: {e}")
                raise