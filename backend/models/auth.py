from datetime import datetime
import re
from uuid import UUID

from models.user import UserRole
from pydantic import BaseModel, Field, field_validator


class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    id: UUID


class UserPublic(BaseModel):
    id: UUID
    email: str
    user_name: str
    role: UserRole
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class LoginModal(BaseModel):
    Email: str = Field(min_length=3, max_length=320)
    Password: str = Field(min_length=1, max_length=256)


class SignupModal(BaseModel):
    Name: str = Field(min_length=1, max_length=120)
    Email: str = Field(min_length=3, max_length=320)
    Password: str = Field(min_length=6, max_length=256)

    @field_validator("Name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Full name is required")
        return cleaned

    @field_validator("Email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", cleaned):
            raise ValueError("Enter a valid email address")
        return cleaned
