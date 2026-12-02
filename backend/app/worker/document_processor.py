from pathlib import Path

import pymupdf
from PIL import Image, ImageOps, UnidentifiedImageError

from app.worker.config import WorkerSettings
from app.worker.documentTypes import PageContent, TextSpan, buildPageContent
from app.worker.errors import PermanentWorkerError
from app.worker.ocr_service import OcrService


class DocumentProcessor:
    """Validates allowed file formats and extracts page text with coordinates."""

    def __init__(self, settings: WorkerSettings, ocrService: OcrService):
        self.settings = settings
        self.ocrService = ocrService

    @staticmethod
    def detectFormat(filePath: Path) -> str:
        try:
            with filePath.open("rb") as fileHandle:
                signature = fileHandle.read(1024)
        except OSError as error:
            raise PermanentWorkerError("Document could not be read", "validate") from error

        if signature.startswith(b"%PDF-"):
            return "application/pdf"
        if signature.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if signature.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        raise PermanentWorkerError("Unsupported document format", "validate")

    def extract(self, filePath: Path, declaredMimeType: str) -> tuple[str, list[PageContent]]:
        actualMimeType = self.detectFormat(filePath)
        allowed = {"application/pdf", "image/png", "image/jpeg"}
        declared = (declaredMimeType or "").split(";", 1)[0].strip().lower()
        if declared == "image/jpg":
            declared = "image/jpeg"
        if actualMimeType not in allowed or declared not in allowed or declared != actualMimeType:
            raise PermanentWorkerError("Document MIME type does not match its content", "validate")
        if actualMimeType == "application/pdf":
            return actualMimeType, self._extractPdf(filePath)
        return actualMimeType, [self._extractImage(filePath)]

    def _extractPdf(self, filePath: Path) -> list[PageContent]:
        try:
            pdfDocument = pymupdf.open(filePath, filetype="pdf")
        except Exception as error:
            raise PermanentWorkerError("PDF could not be opened", "extract") from error

        pages: list[PageContent] = []
        try:
            if pdfDocument.needs_pass:
                raise PermanentWorkerError("Password-protected PDFs are unsupported", "extract")
            for pageIndex, page in enumerate(pdfDocument):
                pageNo = pageIndex + 1
                spans = self._pdfTextSpans(page)
                width = float(page.rect.width)
                height = float(page.rect.height)
                content = buildPageContent(pageNo, width, height, spans)
                if len(content.text.strip()) < 25:
                    ocrSpans, width, height = self.ocrService.recognizePdfPage(
                        page, self.settings.ocrDpi
                    )
                    content = buildPageContent(pageNo, width, height, ocrSpans)
                pages.append(content)
        except PermanentWorkerError:
            raise
        except Exception as error:
            raise PermanentWorkerError("A PDF page could not be processed", "extract") from error
        finally:
            pdfDocument.close()
        return pages

    @staticmethod
    def _pdfTextSpans(page) -> list[TextSpan]:
        spans: list[TextSpan] = []
        pageData = page.get_text("dict")
        for block in pageData.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    text = str(span.get("text", "")).strip()
                    bbox = span.get("bbox")
                    if text and bbox and len(bbox) == 4:
                        spans.append(
                            TextSpan(text, tuple(float(value) for value in bbox), 1.0)
                        )
        return spans

    def _extractImage(self, filePath: Path) -> PageContent:
        try:
            with Image.open(filePath) as source:
                image = ImageOps.exif_transpose(source).convert("RGB")
                spans = self.ocrService.recognizeImage(image)
                return buildPageContent(1, float(image.width), float(image.height), spans)
        except PermanentWorkerError:
            raise
        except (OSError, UnidentifiedImageError) as error:
            raise PermanentWorkerError("Image could not be decoded", "extract") from error
