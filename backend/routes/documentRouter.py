from typing import Annotated
from uuid import UUID

from controllers.authController import getCurrentUser
from controllers.documentController import (
    cancelDocumentUploadController,
    completeDocumentUploadController,
    createDocumentUploadController,
    delDocumentsController,
    downloadDocumentsController,
    getDocumentsController,
    listDocumentsController,
    uploadDocumentPartController,
    uploadController,
)
from fastapi import Depends, File, Request, UploadFile
from fastapi.params import Path
from fastapi.routing import APIRouter
from models.apiModels import DocumentUploadComplete
from models.user import User
from sqlmodel import Session
from utils.db import getSession

documentRouter = APIRouter(prefix="/documents", tags=["Documents"])


@documentRouter.post("/uploads")
def createUpload(
    user: User = Depends(getCurrentUser),  # noqa: B008
):
    return createDocumentUploadController()


@documentRouter.put("/uploads/{upload_id}/parts/{part_index}")
async def uploadPart(
    upload_id: UUID,
    part_index: int,
    request: Request,
    user: User = Depends(getCurrentUser),  # noqa: B008
):
    contents = await request.body()
    return uploadDocumentPartController(upload_id, part_index, contents, user)


@documentRouter.post("/uploads/{upload_id}/complete")
def completeUpload(
    upload_id: UUID,
    payload: DocumentUploadComplete,
    user: User = Depends(getCurrentUser),  # noqa: B008
    session: Session = Depends(getSession),  # noqa: B008
):
    return completeDocumentUploadController(upload_id, payload, user, session)


@documentRouter.delete("/uploads/{upload_id}")
def cancelUpload(
    upload_id: UUID,
    part_count: int = 0,
    user: User = Depends(getCurrentUser),  # noqa: B008
):
    return cancelDocumentUploadController(upload_id, part_count, user)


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
