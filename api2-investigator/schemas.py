from pydantic import BaseModel
from datetime import datetime


class LookupRequest(BaseModel):
    query: str


class LookupResponse(BaseModel):
    query: str
    type: str
    status: str


class WatchlistCreate(BaseModel):
    value: str


class WatchlistItem(BaseModel):
    id: int
    value: str
    type: str
    status: str
    created_at: datetime | None = None

    class Config:
        from_attributes = True


class AlertItem(BaseModel):
    id: int
    watchlist_value: str
    type: str
    severity: str
    message: str
    status: str
    created_at: datetime | None = None

    class Config:
        from_attributes = True