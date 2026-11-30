from typing import Annotated

from controllers.authController import getCurrentUser
from controllers.documentController import (
    delDocumentsController,
    downloadDocumentsController,
    getDocumentsController,
    listDocumentsController,
    uploadController,
)
from fastapi import Depends, File, UploadFile
from fastapi.params import Path
from fastapi.routing import APIRouter
from models.user import User
from sqlmodel import Session
from utils.db import getSession

documentRouter = APIRouter(prefix="/documents", tags=["Documents"])


@documentRouter.post("/")
async def upload(
    file: UploadFile = File(...),
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return await uploadController(file, user, session)


@documentRouter.get("/")
async def list(
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return await listDocumentsController(user, session)


@documentRouter.get("/{docId}")
async def getDoc(
    docId: Annotated[str, Path()],
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return await getDocumentsController(docId, user, session)


@documentRouter.delete("/{docId}")
async def deleteDoc(
    docId: Annotated[str, Path()],
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return await delDocumentsController(docId, user, session)


@documentRouter.get("/{document_id}/original/download")
async def downloadDoc(
    document_id: Annotated[str, Path()],
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return await downloadDocumentsController(document_id, user, session)
