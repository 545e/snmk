"""Private operator records. Store masked contact references only."""

import os
import uuid
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from web.map_access import database, grant

router = APIRouter(prefix="/api/map/v5/contacts", tags=["MAP profiles"])


class Profile(BaseModel):
    model_config = ConfigDict(
        extra="forbid", str_strip_whitespace=True, allow_inf_nan=False
    )
    name: str = Field(min_length=1, max_length=80)
    primary: str = Field(pattern=r"^[0-9]{2}$")
    alternate: str = Field(default="", pattern=r"^([0-9]{2})?$")
    city: str = Field(max_length=80)
    region: str = Field(max_length=80)
    lat: float | None = Field(default=None, ge=-90, le=90)
    lng: float | None = Field(default=None, ge=-180, le=180)
    consent: bool = Field(strict=True)

    @model_validator(mode="after")
    def check_consent(self):
        if not self.consent or (self.lat is None) != (self.lng is None):
            raise ValueError("Consent and paired coordinates required")
        return self


def owner(request):
    active = grant(request)
    if not active:
        raise HTTPException(423, "Unlock MAP first.")
    return active["account"]


def cipher():
    try:
        return Fernet(os.environ.get("SNMK_MAP_PROFILE_KEY", "").encode())
    except ValueError:
        raise HTTPException(
            503, "Configure SNMK_MAP_PROFILE_KEY to enable encrypted profiles."
        ) from None


def prepare(db):
    db.execute("""CREATE TABLE IF NOT EXISTS map_private_profiles (
        id TEXT PRIMARY KEY, account TEXT NOT NULL, payload BLOB NOT NULL, updated TEXT NOT NULL)""")


@router.get("")
def contacts(request: Request):
    account = owner(request)
    vault = cipher()
    with database() as db:
        prepare(db)
        rows = db.execute(
            "SELECT * FROM map_private_profiles WHERE account=? ORDER BY updated DESC",
            (account,),
        )
        try:
            return [
                dict(
                    Profile.model_validate_json(
                        vault.decrypt(row["payload"])
                    ).model_dump(),
                    id=row["id"],
                    updated=row["updated"],
                )
                for row in rows
            ]
        except (InvalidToken, ValidationError):
            raise HTTPException(503, "Profile key or record unavailable.") from None


@router.post("")
@router.put("/{record}")
async def save(request: Request, record: uuid.UUID | None = None):
    account = owner(request)
    try:
        profile = Profile.model_validate(await request.json())
    except ValueError:
        raise HTTPException(
            422, "Check profile fields, coordinates and consent."
        ) from None
    payload = cipher().encrypt(profile.model_dump_json().encode())
    updated = datetime.now(tz=timezone.utc).isoformat()
    with database() as db:
        prepare(db)
        if record:
            changed = db.execute(
                "UPDATE map_private_profiles SET payload=?,updated=? WHERE id=? AND account=?",
                (payload, updated, str(record), account),
            )
            if not changed.rowcount:
                raise HTTPException(404, "Profile unavailable.")
        else:
            record = uuid.uuid4()
            db.execute(
                "INSERT INTO map_private_profiles VALUES (?,?,?,?)",
                (str(record), account, payload, updated),
            )
    return {"id": str(record)}


@router.delete("/{record}")
def revoke(record: uuid.UUID, request: Request):
    account = owner(request)
    with database() as db:
        prepare(db)
        db.execute(
            "DELETE FROM map_private_profiles WHERE account=? AND id=?",
            (account, str(record)),
        )
    return {"removed": True}
