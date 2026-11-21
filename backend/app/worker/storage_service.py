import hashlib
from pathlib import Path
from uuid import UUID

from models.scans import Documents
from utils.db import supabase
from utils.encryption import decryptFile, encryptFile

from app.worker.config import WorkerSettings
from app.worker.errors import PermanentWorkerError, RetryableWorkerError


class StorageService:
    """Private Supabase Storage adapter using the existing encrypted objects."""

    def __init__(self, settings: WorkerSettings, storageClient=None):
        self.settings = settings
        self.storageClient = storageClient or supabase
        self.bucketName = "scan files"

    def downloadOriginal(self, document: Documents, tempDirectory: Path) -> Path:
        if not document.storage_key:
            raise PermanentWorkerError("Document has no storage key", "storage.download")
        maxEncryptedBytes = self.settings.maxFileBytes + 28
        if document.size_bytes > maxEncryptedBytes:
            raise PermanentWorkerError("Document exceeds configured size limit", "validate")
        try:
            encryptedContent = self.storageClient.storage.from_(self.bucketName).download(
                document.storage_key
            )
        except Exception as error:
            statusCode = getattr(error, "status_code", None)
            if statusCode in (400, 404):
                raise PermanentWorkerError("Original object is missing", "storage.download") from error
            raise RetryableWorkerError("Private storage download failed", "storage.download") from error

        if not isinstance(encryptedContent, bytes):
            raise PermanentWorkerError("Storage returned an invalid object", "storage.download")
        if len(encryptedContent) != document.size_bytes:
            raise PermanentWorkerError("Stored object size does not match metadata", "validate")
        if document.sha256:
            actualHash = hashlib.sha256(encryptedContent).hexdigest()
            if actualHash.lower() != document.sha256.lower():
                raise PermanentWorkerError("Stored object checksum does not match metadata", "validate")

        try:
            originalContent = decryptFile(encryptedContent)
        except Exception as error:
            raise PermanentWorkerError("Original object could not be decrypted", "storage.decrypt") from error
        if len(originalContent) > self.settings.maxFileBytes:
            raise PermanentWorkerError("Document exceeds configured size limit", "validate")

        filePath = tempDirectory / "original.document"
        try:
            filePath.write_bytes(originalContent)
        except OSError as error:
            raise RetryableWorkerError("Temporary file could not be written", "storage.local") from error
        return filePath

    def uploadSanitized(
        self,
        userId: UUID,
        redactionId: UUID,
        attemptCount: int,
        mimeType: str,
        outputPath: Path,
    ) -> str:
        try:
            outputContent = outputPath.read_bytes()
            encryptedOutput = encryptFile(outputContent)
        except OSError as error:
            raise RetryableWorkerError("Sanitized output could not be read", "storage.upload") from error
        except Exception as error:
            raise PermanentWorkerError("Sanitized output could not be encrypted", "storage.encrypt") from error

        extension = {"application/pdf": "pdf", "image/png": "png", "image/jpeg": "jpg"}.get(
            mimeType, "bin"
        )
        storageKey = (
            f"sanitized/{userId}/{redactionId}/attempt-{attemptCount}.{extension}.enc"
        )
        try:
            self.storageClient.storage.from_(self.bucketName).upload(
                path=storageKey,
                file=encryptedOutput,
                file_options={"content-type": mimeType, "upsert": "true"},
            )
        except Exception as error:
            raise RetryableWorkerError("Sanitized output upload failed", "storage.upload") from error
        return storageKey
